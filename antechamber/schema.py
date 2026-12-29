"""JSON Schema for what crosses the boundary, so any consumer (another language, a model's structured-output setting, a test) can check a package.

`package_schema(profile)` describes exactly what a profile can produce: only the allowed fields, enums as enums, codes as codes, times as `<name>_ago_s`
integers. `evidence_schema()` describes the trusted-side record."""
from __future__ import annotations

from typing import Any

from .profile import Profile, Rule

DRAFT = "https://json-schema.org/draft/2020-12/schema"


def evidence_schema() -> dict[str, Any]:
    return {"$schema": DRAFT, "title": "Evidence", "type": "object", "required": ["id", "scope", "kind"],
            "properties": {"id": {"type": "string"}, "scope": {"type": "string"}, "kind": {"type": "string"}, "facts": {"type": "object"}, "refs": {"type": "object"}}}


def _item(kind: str, rule: Rule, max_text: int) -> dict[str, Any]:
    props: dict[str, Any] = {"id": {"type": "string"}, "kind": {"const": kind}}
    for name in rule.send:
        if name in rule.identifiers:
            props[name] = {"type": "string", "pattern": r"^[a-z0-9][a-z2-7]{5,25}$"}
        elif name in rule.times:
            props[name + "_ago_s"] = {"type": "integer", "minimum": 0}
        elif name in rule.enums:
            props[name] = {"enum": list(rule.enums[name])}
        elif name in rule.tokens:
            props[name] = {"type": "string", "pattern": r"^[A-Za-z0-9._:@/+-]{1,64}$"}
        elif name in rule.text:
            if max_text > 0:
                props[name] = {"type": "string", "maxLength": max_text}
        else:
            props[name] = {"type": ["number", "boolean"]}
    return {"type": "object", "properties": props, "required": ["id", "kind"], "additionalProperties": False}


def package_schema(profile: Profile) -> dict[str, Any]:
    return {"$schema": DRAFT, "title": f"Package ({profile.name})", "type": "object", "required": ["scope", "profile", "items"], "additionalProperties": False,
            "properties": {"scope": {"type": "string"}, "profile": {"const": profile.name},
                           "items": {"type": "array", "items": {"oneOf": [_item(k, r, profile.max_text) for k, r in profile.rules.items()]}}}}
