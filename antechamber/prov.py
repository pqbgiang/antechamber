"""W3C PROV-JSON out: the lineage of results as entities, activities and agents.

Each model call is an activity that used a package (derived from evidence entities), generated a result, and was associated with an agent."""
from __future__ import annotations

from typing import Any, Iterable, Mapping


def to_prov(entries: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    doc: dict[str, Any] = {"prefix": {"ac": "https://example.org/antechamber#"}, "entity": {}, "activity": {}, "agent": {}, "used": {}, "wasGeneratedBy": {},
                           "wasDerivedFrom": {}, "wasAssociatedWith": {}}
    for e in entries:
        n = e["seq"]
        act, pkg, res, ag = f"ac:call-{n}", f"ac:package-{e.get('package_hash') or n}", f"ac:result-{e.get('result_id') or n}", f"ac:agent-{e.get('agent', '')}"
        doc["activity"][act] = {"prov:startTime": e["at"], "ac:job": e.get("job", ""), "ac:outcome": e.get("outcome", "")}
        doc["agent"][ag] = {"prov:type": "prov:SoftwareAgent"}
        doc["entity"][pkg] = {"ac:profile": e.get("profile", "")}
        doc["entity"][res] = {}
        doc["used"][f"_:u{n}"] = {"prov:activity": act, "prov:entity": pkg}
        doc["wasGeneratedBy"][f"_:g{n}"] = {"prov:entity": res, "prov:activity": act}
        doc["wasAssociatedWith"][f"_:a{n}"] = {"prov:activity": act, "prov:agent": ag}
        for i, ev in enumerate(e.get("evidence_ids", [])):
            doc["entity"][f"ac:evidence-{ev}"] = {}
            doc["wasDerivedFrom"][f"_:d{n}_{i}"] = {"prov:generatedEntity": pkg, "prov:usedEntity": f"ac:evidence-{ev}"}
    return doc
