"""Projection: evidence in, a small package out. Allowlist only; everything else is dropped and counted.

The package is plain data (dicts, lists, numbers, short words) with a hash. It carries counts of what was kept, dropped and replaced, and says when a job's
needs are not met, so a caller can answer "not enough evidence" without sending more. With a gate, the real names that were just replaced by codes are added
to the gate's known values, so a name cannot slip back in through another field."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Iterable, Sequence

from .evidence import Evidence
from .gate import Gate
from .profile import Need, Profile
from .pseudonym import Resolver


@dataclass
class Package:
    scope: str
    profile: str
    items: list[dict[str, Any]]
    kept: int = 0
    dropped: int = 0
    replaced: int = 0
    dropped_names: list[str] = field(default_factory=list)   # names of fields that were left out (never their values)
    missing: list[str] = field(default_factory=list)         # "kind.field" the job needed and the evidence did not have
    truncated: bool = False
    hash: str = ""

    @property
    def enough(self) -> bool:
        return not self.missing

    def as_dict(self) -> dict[str, Any]:
        return {"scope": self.scope, "profile": self.profile, "items": self.items}

    def evidence_ids(self) -> list[str]:
        return [it["id"] for it in self.items]

    def report(self) -> dict[str, Any]:
        """What the ledger records: counts and hashes, never content."""
        return {"scope": self.scope, "profile": self.profile, "kept": self.kept, "dropped": self.dropped, "replaced": self.replaced,
                "missing": list(self.missing), "truncated": self.truncated, "package_hash": self.hash, "evidence_ids": self.evidence_ids()}


def _drop(pkg: Package, name: str) -> None:
    pkg.dropped += 1
    if name not in pkg.dropped_names:
        pkg.dropped_names.append(name)


def project(evidence: Sequence[Evidence], profile: Profile, resolver: Resolver, *, needs: Iterable[Need] = (), now: float | None = None,
            gate: Gate | None = None, max_items: int | None = None) -> Package:
    scopes = {e.scope for e in evidence}
    if len(scopes) > 1:
        raise ValueError("one package never mixes scopes")
    pkg = Package(scope=next(iter(scopes), ""), profile=profile.name, items=[])
    learned: list[str] = []
    for n, e in enumerate(evidence):
        if max_items is not None and n >= max_items:
            pkg.truncated = True
            break
        rule = profile.rule(e.kind)
        if rule is None:                         # a kind the profile does not know is not sent at all
            for name in e.facts:
                _drop(pkg, name)
            continue
        item: dict[str, Any] = {"id": e.id, "kind": e.kind}
        for name, value in e.facts.items():
            if name not in rule.send:
                _drop(pkg, name)
            elif name in rule.identifiers:
                if isinstance(value, str) and value:
                    item[name] = resolver.learn(rule.letter.get(name, name[:1]), value)
                    learned.append(value)
                    pkg.replaced += 1
                    pkg.kept += 1
                else:
                    _drop(pkg, name)
            elif name in rule.times:
                if isinstance(value, (int, float)) and not isinstance(value, bool) and now is not None:
                    item[name + "_ago_s"] = max(0, int(now - value))
                    pkg.kept += 1
                else:
                    _drop(pkg, name)             # an exact time is never sent: without `now` it is left out
            elif isinstance(value, (bool, int, float)):
                item[name] = value
                pkg.kept += 1
            elif isinstance(value, str) and rule.string_ok(name, value, profile.max_text):
                item[name] = value
                pkg.kept += 1
            else:
                _drop(pkg, name)
        pkg.items.append(item)
    for need in needs:
        have = [it for it in pkg.items if it["kind"] == need.kind]
        for f in need.fields:
            if not any(f in it or f + "_ago_s" in it for it in have):
                pkg.missing.append(f"{need.kind}.{f}")
    pkg.hash = hashlib.sha256(json.dumps(pkg.as_dict(), sort_keys=True, separators=(",", ":")).encode()).hexdigest()[:24]
    if gate is not None:
        gate.extended(learned).check(pkg.as_dict())      # raises GateBlocked: the caller counts it and does not send
    return pkg
