"""OpenTelemetry out, without the dependency: a ledger line as an OTLP-style span dictionary.

Attribute names follow OpenTelemetry's generative-AI conventions (`gen_ai.*`), which are still marked experimental upstream: check them before relying on
exact names. Our own attributes are under `antechamber.*`. Hand the dictionaries to any OTLP/JSON exporter."""
from __future__ import annotations

import hashlib
from typing import Any, Mapping


def span(entry: Mapping[str, Any], trace_id: str | None = None) -> dict[str, Any]:
    tid = trace_id or hashlib.sha256(str(entry.get("scope", "")).encode()).hexdigest()[:32]
    sid = str(entry["hash"])[:16]
    t = int(entry["at"]) * 1_000_000_000
    attrs = {
        "gen_ai.operation.name": "chat", "gen_ai.system": entry.get("provider", ""), "gen_ai.request.model": entry.get("model", ""),
        "gen_ai.usage.input_tokens": entry.get("tokens_in", 0), "gen_ai.usage.output_tokens": entry.get("tokens_out", 0),
        "antechamber.agent": entry.get("agent", ""), "antechamber.job": entry.get("job", ""), "antechamber.outcome": entry.get("outcome", ""),
        "antechamber.profile": entry.get("profile", ""), "antechamber.package_hash": entry.get("package_hash", ""),
        "antechamber.kept": entry.get("kept", 0), "antechamber.dropped": entry.get("dropped", 0), "antechamber.replaced": entry.get("replaced", 0),
        "antechamber.ledger_seq": entry.get("seq", 0),
    }
    return {"traceId": tid, "spanId": sid, "name": f"{entry.get('job', 'call')} {entry.get('model', '') or 'rules'}".strip(), "kind": "SPAN_KIND_CLIENT",
            "startTimeUnixNano": str(t), "endTimeUnixNano": str(t),
            "attributes": [{"key": k, "value": {"intValue": str(v)} if isinstance(v, int) and not isinstance(v, bool) else {"stringValue": str(v)}} for k, v in attrs.items()],
            "status": {"code": "STATUS_CODE_ERROR" if entry.get("outcome") == "blocked" else "STATUS_CODE_OK"}}
