"""The egress gate: the last check before anything leaves. Fail closed.

Redaction is a filter that sometimes misses, so the gate does not try to repair a package: if anything survives that should not, the whole package is
blocked and counted. Checks, strongest first:

1. **Known values**: the scope's own tokens, logins, hostnames, canaries. Exact matches, also lower-case, base64 and URL-encoded. Values shorter than
   `min_known` (default 4) would block too much and are skipped; `Gate.skipped_known` says how many.
2. **Secret shapes**: JWTs, GitHub and cloud tokens, API keys, private-key headers, `password is X` style text.
3. **High entropy**: long random-looking strings. UUIDs and hex digests of 32, 40, 64 or 128 characters (commit ids, checksums, image digests) are exempt by default,
   because they are common and harmless in security evidence; pass `allow_hex_digests=False` if a hex string can be a secret in your data.

A pattern gate cannot find a plain, low-entropy secret that it was never told about. That is why check 1 exists: feed it every secret you hold."""
from __future__ import annotations

import base64
import json
import math
import re
import urllib.parse
from dataclasses import dataclass
from typing import Any, Iterable

SHAPES = (
    ("jwt", re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}")),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("api-key", re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|proj)?[-_]?[A-Za-z0-9_-]{20,}")),
    ("aws-key-id", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"xox[bpas]-[A-Za-z0-9-]{10,}")),
    ("bearer", re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
)
_KEYWORD = re.compile(r"(?i)\b(?:password|passwd|pwd|passphrase|secret|token|api[_-]?key|apikey)\b\s*(?:is|are|=|:)?\s*[\"']?([^\s\"',;]{6,})")
_MASKED = re.compile(r"^\[?[a-z-]+\]?$|^[*xX.#-]+$")
_RUN = re.compile(r"[A-Za-z0-9+/_=-]{24,}")
_HEX = re.compile(r"[0-9a-fA-F]+")
_HEX_LENGTHS = (32, 40, 64, 128)
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


@dataclass(frozen=True)
class Hit:
    check: str          # "known-value", a shape name, "keyword-secret" or "entropy"
    path: str           # where in the package, e.g. "items[2].detail"; never the value


class GateBlocked(Exception):
    def __init__(self, hits: list[Hit]):
        super().__init__("package blocked: " + ", ".join(f"{h.check} at {h.path}" for h in hits[:5]))
        self.hits = hits


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in (s.count(ch) for ch in set(s)))


def _variants(v: str) -> set[str]:
    return {x for x in {v, v.lower(), urllib.parse.quote(v, safe=""), base64.b64encode(v.encode()).decode().rstrip("=")} if len(x) >= 4}


class Gate:
    def __init__(self, known_values: Iterable[str] = (), *, entropy_bits: float = 3.7, min_len: int = 24, min_known: int = 4, allow_hex_digests: bool = True):
        raw = [str(v) for v in known_values if v]
        self._raw = raw
        self.skipped_known = sum(1 for v in raw if len(v) < min_known)
        self._known = sorted({x for v in raw if len(v) >= min_known for x in _variants(v)}, key=len, reverse=True)
        self._cfg = dict(entropy_bits=entropy_bits, min_len=min_len, min_known=min_known, allow_hex_digests=allow_hex_digests)
        self._bits, self._min, self._hex = entropy_bits, min_len, allow_hex_digests

    def extended(self, more: Iterable[str]) -> "Gate":
        """A gate that also knows `more` values (the real names a projection just replaced by codes must not appear anywhere else)."""
        return Gate([*self._raw, *more], **self._cfg)

    def inspect(self, package: Any) -> list[Hit]:
        hits: list[Hit] = []
        self._walk(package, "$", hits)
        return hits

    def check(self, package: Any) -> None:
        hits = self.inspect(package)
        if hits:
            raise GateBlocked(hits)

    def _walk(self, node: Any, path: str, hits: list[Hit]) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                self._text(str(k), f"{path}.{k}#key", hits)
                self._walk(v, f"{path}.{k}", hits)
        elif isinstance(node, (list, tuple)):
            for i, v in enumerate(node):
                self._walk(v, f"{path}[{i}]", hits)
        elif isinstance(node, str):
            self._text(node, path, hits)
        elif isinstance(node, (bytes, bytearray)):
            self._text(bytes(node).decode("latin-1"), path, hits)
        elif node is not None and not isinstance(node, (int, float, bool)):
            self._text(json.dumps(node, default=str), path, hits)

    def _text(self, text: str, path: str, hits: list[Hit]) -> None:
        low = text.lower()
        for k in self._known:
            if k in text or k.lower() in low:
                hits.append(Hit("known-value", path))
                return
        for name, rx in SHAPES:
            if rx.search(text):
                hits.append(Hit(name, path))
                return
        for m in _KEYWORD.finditer(text):
            v = m.group(1)
            if (re.search(r"\d", v) or re.search(r"[^A-Za-z0-9]", v)) and not _MASKED.match(v) and not v.startswith("[") and not v.endswith("]"):
                hits.append(Hit("keyword-secret", path))
                return
        for run in _RUN.findall(text):
            pieces = run.split("/")
            candidates = pieces + ([run] if len(pieces) <= 4 else [])      # a long path is judged piece by piece, a base64 blob as a whole
            for w in candidates:
                if len(w) < self._min or not (re.search(r"\d", w) and re.search(r"[A-Za-z]", w)):
                    continue
                if _UUID.fullmatch(w) or (self._hex and _HEX.fullmatch(w) and len(w) in _HEX_LENGTHS):
                    continue
                if _entropy(w) >= self._bits:
                    hits.append(Hit("entropy", path))
                    return
