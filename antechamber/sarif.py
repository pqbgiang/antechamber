"""SARIF in: turn a SARIF 2.1.0 log (Semgrep, CodeQL, gitleaks, many others) into `Evidence`.

Only structure is taken as `facts` (rule id, severity, file, line, tool). The message text and snippets, which can hold anything, go to `refs` for the person
who traces back and are never offered to a profile. `RULES` is a ready allowlist for these findings."""
from __future__ import annotations

import hashlib
from typing import Any, Mapping

from .evidence import Evidence
from .profile import Rule

SEVERITIES = ("critical", "high", "medium", "low", "info")
RULES = {"finding": Rule(send=("rule", "severity", "file", "line", "tool"), identifiers=("file",), tokens=("rule", "tool"),
                         enums={"severity": SEVERITIES}, letter={"file": "f"})}


def _severity(result: Mapping[str, Any], rule: Mapping[str, Any]) -> str:
    for src in (result.get("properties") or {}, rule.get("properties") or {}):
        score = src.get("security-severity")
        try:
            s = float(score)
            return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low" if s > 0 else "info"
        except (TypeError, ValueError):
            pass
    return {"error": "high", "warning": "medium", "note": "low", "none": "info"}.get(str(result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"), "medium")


def from_sarif(doc: Mapping[str, Any], scope: str) -> list[Evidence]:
    out: list[Evidence] = []
    for run in doc.get("runs") or []:
        driver = (run.get("tool") or {}).get("driver") or {}
        tool = str(driver.get("name") or "unknown")
        rules = {r.get("id"): r for r in driver.get("rules") or [] if isinstance(r, dict)}
        for res in run.get("results") or []:
            rid = str(res.get("ruleId") or (res.get("rule") or {}).get("id") or "unknown")
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = str((loc.get("artifactLocation") or {}).get("uri") or "")
            line = (loc.get("region") or {}).get("startLine")
            facts: dict[str, Any] = {"rule": rid, "severity": _severity(res, rules.get(rid, {})), "tool": tool}
            if uri:
                facts["file"] = uri
            if isinstance(line, int):
                facts["line"] = line
            eid = "e-" + hashlib.sha256(f"{tool}|{rid}|{uri}|{line}".encode()).hexdigest()[:10]
            out.append(Evidence(id=eid, scope=scope, kind="finding", facts=facts,
                                refs={"message": str((res.get("message") or {}).get("text") or ""), "path": uri, "line": line,
                                      "snippet": str((loc.get("region") or {}).get("snippet", {}).get("text") or "")}))
    return out
