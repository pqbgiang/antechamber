"""Compact text for a package: the same facts in far fewer tokens than JSON.

One header line per kind, then one line per item with values separated by `|`. Models read this form well and it avoids repeating every key on every row.
`estimate_tokens` is a rough size (characters / 4) for budgets, not a billing figure."""
from __future__ import annotations

from .project import Package


def compact(package: Package) -> str:
    lines = [f"scope {package.scope} profile {package.profile}" + (" truncated" if package.truncated else "")]
    by_kind: dict[str, list[dict]] = {}
    for it in package.items:
        by_kind.setdefault(it["kind"], []).append(it)
    for kind, items in by_kind.items():
        cols = [c for c in dict.fromkeys(k for it in items for k in it) if c not in ("kind",)]
        lines.append(f"{kind}: " + "|".join(cols))
        for it in items:
            lines.append("|".join("" if it.get(c) is None else str(it.get(c)).replace("|", "/").replace("\n", " ") for c in cols))
    return "\n".join(lines)


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)
