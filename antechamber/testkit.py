"""A small kit for proving a package leaks nothing and that protection did not change the answer.

* `canary`, `assert_no_leak`: plant markers in the evidence, project, and assert none can be found in the package (plain, lower-case, base64, URL-encoded).
* `validate`: a tiny JSON Schema checker for the subset `schema.py` produces (type, enum, const, pattern, minimum, maxLength, required, properties, items,
  oneOf, additionalProperties), so a package can be checked against its schema without a dependency.
* `ab_compare`: run the same cases through a reference path (trusted, on the original evidence) and a protected path (on the package), and report how often
  they agree. Use targets you own for the reference path: it sees the raw data."""
from __future__ import annotations

import base64
import json
import re
import urllib.parse
from typing import Any, Callable, Iterable, Mapping, Sequence

from .project import Package


def canary(n: int = 0) -> str:
    """A marker that cannot be mistaken for real data and does not look like a secret shape (so the gate's pattern checks are not what catches it)."""
    return f"canary-{n:02d}-zq7x{n * 7 + 31}k"


def assert_no_leak(package: Package, markers: Iterable[str]) -> None:
    blob = json.dumps(package.as_dict(), sort_keys=True)
    for m in markers:
        for form in (m, m.lower(), urllib.parse.quote(m, safe=""), base64.b64encode(m.encode()).decode().rstrip("=")):
            if form in blob:
                raise AssertionError(f"marker {m!r} leaked into the package ({form!r})")


def validate(instance: Any, schema: Mapping[str, Any], path: str = "$") -> list[str]:
    """Problems found (an empty list means it conforms). Covers the subset used by `schema.py`."""
    errs: list[str] = []
    if "const" in schema and instance != schema["const"]:
        errs.append(f"{path}: not {schema['const']!r}")
    if "enum" in schema and instance not in schema["enum"]:
        errs.append(f"{path}: not one of {schema['enum']}")
    t = schema.get("type")
    if t is not None:
        types = t if isinstance(t, list) else [t]
        py = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "object": dict, "array": list}
        ok = any(isinstance(instance, py[x]) and not (x in ("integer", "number") and isinstance(instance, bool)) for x in types)
        if not ok:
            return errs + [f"{path}: expected {types}"]
    if isinstance(instance, str):
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errs.append(f"{path}: does not match {schema['pattern']}")
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errs.append(f"{path}: longer than {schema['maxLength']}")
    if isinstance(instance, (int, float)) and not isinstance(instance, bool) and "minimum" in schema and instance < schema["minimum"]:
        errs.append(f"{path}: below {schema['minimum']}")
    if isinstance(instance, dict):
        for r in schema.get("required", []):
            if r not in instance:
                errs.append(f"{path}: missing {r}")
        props = schema.get("properties", {})
        for k, v in instance.items():
            if k in props:
                errs += validate(v, props[k], f"{path}.{k}")
            elif schema.get("additionalProperties") is False:
                errs.append(f"{path}: unexpected field {k}")
    if isinstance(instance, list) and "items" in schema:
        for i, v in enumerate(instance):
            errs += validate(v, schema["items"], f"{path}[{i}]")
    if "oneOf" in schema:
        good = sum(1 for s in schema["oneOf"] if not validate(instance, s, path))
        if good != 1:
            errs.append(f"{path}: matches {good} of the allowed shapes, not exactly one")
    return errs


def ab_compare(cases: Sequence[Any], reference: Callable[[Any], Mapping[str, Any]], protected: Callable[[Any], Mapping[str, Any]],
               keys: Sequence[str] = ("detected", "severity", "affected")) -> dict[str, Any]:
    """Agreement between two analyses of the same cases. Each callable returns a dict with the same keys; `affected` may be a list (compared as a set)."""
    n = len(cases)
    agree = {k: 0 for k in keys}
    misses: list[int] = []
    for i, case in enumerate(cases):
        a, b = reference(case), protected(case)
        for k in keys:
            x, y = a.get(k), b.get(k)
            same = set(x) == set(y) if isinstance(x, (list, tuple, set)) and isinstance(y, (list, tuple, set)) else x == y
            agree[k] += int(same)
        if a.get("detected") and not b.get("detected"):
            misses.append(i)
    return {"cases": n, "agreement": {k: (agree[k] / n if n else 1.0) for k in keys}, "false_negatives": misses,
            "false_positives": [i for i, c in enumerate(cases) if not reference(c).get("detected") and protected(c).get("detected")]}
