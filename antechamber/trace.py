"""Trace back: from a result to the evidence behind it to the real source, as far as the person asking may see.

Three hops. Result (a ledger line that produced it), evidence (the ids it was built from), source (the real names and paths, `Evidence.refs`, kept on the
trusted side). An agent sees the first two and never a source. A person in the same scope sees all three. Anyone else sees nothing."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from .evidence import Evidence


@dataclass(frozen=True)
class Viewer:
    scope: str
    role: str            # "agent" or "person"


@dataclass(frozen=True)
class Hop:
    name: str            # "result", "evidence", "source"
    visible: bool
    data: Any = None


def walk(entries: Iterable[Mapping[str, Any]], result_id: str, lookup: Callable[[str], Evidence | None], viewer: Viewer) -> list[Hop]:
    line = next((e for e in entries if e.get("result_id") == result_id), None)
    if line is None or line.get("scope") != viewer.scope:                # another scope learns nothing, not even that the result exists
        return [Hop("result", False), Hop("evidence", False), Hop("source", False)]
    hops = [Hop("result", True, {"seq": line["seq"], "at": line["at"], "agent": line["agent"], "job": line["job"], "outcome": line["outcome"],
                                 "package_hash": line["package_hash"]})]
    ids = list(line.get("evidence_ids", []))
    hops.append(Hop("evidence", True, ids))
    if viewer.role != "person":
        hops.append(Hop("source", False))
        return hops
    sources = {}
    for i in ids:
        ev = lookup(i)
        if ev is not None and ev.scope == viewer.scope:
            sources[i] = dict(ev.refs)
    hops.append(Hop("source", True, sources))
    return hops


def calls_using(entries: Iterable[Mapping[str, Any]], evidence_id: str) -> list[dict]:
    """The other direction: every model call that used a piece of evidence (for 'where did this go?')."""
    return [dict(e) for e in entries if evidence_id in e.get("evidence_ids", [])]
