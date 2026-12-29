"""The ledger: one hash-chained line per model call. Counts and hashes only, never content.

Each line holds the fingerprint of the line before it, so changing or deleting a line later breaks the chain from that point. With a `key`, each line is also
signed (HMAC), so someone who can rewrite the whole file still cannot forge a chain without the key. A `Sink` stores the lines: `MemorySink` for tests,
`JsonlSink` for a file; any object with `append(entry)`, `last()` and `entries()` works (a database table, for example)."""
from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Protocol

GENESIS = "genesis"


class Sink(Protocol):
    def append(self, entry: dict) -> None: ...
    def last(self) -> dict | None: ...
    def entries(self) -> list[dict]: ...


class MemorySink:
    def __init__(self) -> None:
        self._e: list[dict] = []

    def append(self, entry: dict) -> None:
        self._e.append(entry)

    def last(self) -> dict | None:
        return self._e[-1] if self._e else None

    def entries(self) -> list[dict]:
        return list(self._e)


class JsonlSink:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def append(self, entry: dict) -> None:
        with self.path.open("a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")

    def entries(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf-8").splitlines() if line.strip()]

    def last(self) -> dict | None:
        e = self.entries()
        return e[-1] if e else None


def _body(entry: Mapping[str, Any]) -> bytes:
    return json.dumps({k: v for k, v in entry.items() if k not in ("hash", "sig")}, sort_keys=True, separators=(",", ":")).encode()


def _hash(entry: Mapping[str, Any]) -> str:
    return hashlib.sha256(_body(entry)).hexdigest()[:32]


@dataclass(frozen=True)
class Verdict:
    ok: bool
    bad_index: int | None = None
    reason: str = ""


def verify(entries: Iterable[Mapping[str, Any]], key: bytes | None = None) -> Verdict:
    prev, seq = GENESIS, 0
    for i, e in enumerate(entries):
        if e.get("prev") != prev:
            return Verdict(False, i, "the line does not follow the one before it")
        if e.get("seq") != seq:
            return Verdict(False, i, "a line is missing or out of order")
        if e.get("hash") != _hash(e):
            return Verdict(False, i, "the line was changed after it was written")
        if key is not None and not hmac.compare_digest(str(e.get("sig", "")), hmac.new(key, str(e["hash"]).encode(), hashlib.sha256).hexdigest()):
            return Verdict(False, i, "the signature does not match")
        prev, seq = e["hash"], seq + 1
    return Verdict(True)


class Ledger:
    def __init__(self, sink: Sink | None = None, *, key: bytes | None = None, clock: Callable[[], float] = time.time):
        self.sink, self._key, self._clock = sink or MemorySink(), key, clock

    def append(self, *, agent: str, job: str, provider: str = "", model: str = "", report: Mapping[str, Any] | None = None, outcome: str = "sent",
               tokens_in: int = 0, tokens_out: int = 0, result_id: str = "", blocked_checks: Iterable[str] = ()) -> dict:
        """`report` is `Package.report()` (or {} for a call that used no package). `outcome`: "sent", "blocked" (the gate refused), "rules" (no model used)."""
        r = dict(report or {})
        last = self.sink.last()
        entry: dict[str, Any] = {
            "seq": (last["seq"] + 1) if last else 0, "prev": last["hash"] if last else GENESIS, "at": int(self._clock()),
            "scope": r.get("scope", ""), "agent": agent, "job": job, "provider": provider, "model": model, "outcome": outcome,
            "profile": r.get("profile", ""), "kept": r.get("kept", 0), "dropped": r.get("dropped", 0), "replaced": r.get("replaced", 0),
            "package_hash": r.get("package_hash", ""), "evidence_ids": list(r.get("evidence_ids", [])), "result_id": result_id,
            "blocked_checks": sorted(set(blocked_checks)), "tokens_in": int(tokens_in), "tokens_out": int(tokens_out),
        }
        entry["hash"] = _hash(entry)
        if self._key is not None:
            entry["sig"] = hmac.new(self._key, entry["hash"].encode(), hashlib.sha256).hexdigest()
        self.sink.append(entry)
        return entry

    def verify(self) -> Verdict:
        return verify(self.sink.entries(), self._key)
