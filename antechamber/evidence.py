"""Evidence: what the trusted side knows about one finding or fact, split in two on purpose.

`facts` are the things a model may be allowed to see (after the profile and the gate have their say). `refs` are the real names, paths and ids kept on the
trusted side so a person can trace a result back; they are never projected. Pure standard library, no I/O."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass(frozen=True)
class Evidence:
    id: str                      # stable id inside the scope, e.g. "e-4f2a"
    scope: str                   # one organization or workspace: nothing crosses scopes
    kind: str                    # "finding", "dependency", "event", ...
    facts: Mapping[str, Any] = field(default_factory=dict)   # candidates for a package; a profile decides which are sent
    refs: Mapping[str, Any] = field(default_factory=dict)    # real source references; never sent

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "scope": self.scope, "kind": self.kind, "facts": dict(self.facts), "refs": dict(self.refs)}

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> "Evidence":
        return cls(id=str(d["id"]), scope=str(d["scope"]), kind=str(d["kind"]), facts=dict(d.get("facts") or {}), refs=dict(d.get("refs") or {}))

    def fingerprint(self) -> str:
        """Same facts, same fingerprint: a cache key, so an unchanged piece of evidence is never sent twice."""
        body = json.dumps({"k": self.kind, "f": self.facts}, sort_keys=True, default=str, separators=(",", ":"))
        return hashlib.sha256(body.encode()).hexdigest()[:16]
