"""Profiles: for each kind of evidence, which fields may leave, and what a string value must be to leave.

Default is deny. A field that is not in `send` is dropped and counted. Numbers and booleans in `send` pass. A **string** passes only if its field is declared
one of three ways, so a profile author cannot leak a name by forgetting a rule:

* `enums`:       the value must be one of the listed words (severity levels, statuses).
* `tokens`:      the value must look like a short token (a rule id, a CWE id, a package name, a version): letters, digits and `._:@/+-`, at most 64 long.
* `text`:        short free text, only in a profile that allows it (`max_text` > 0), up to that length.

`identifiers` are replaced by stable codes before they leave; `times` are sent as seconds before `now`. `needs` lets a job say what it cannot do without,
so a missing field means "not enough evidence" before any call, never a reason to send more."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Mapping

TOKEN = re.compile(r"[A-Za-z0-9._:@/+-]{1,64}")


@dataclass(frozen=True)
class Rule:
    send: tuple[str, ...]                                              # fields allowed out
    identifiers: tuple[str, ...] = ()                                  # of those, replaced by stable codes (hosts, services, paths)
    times: tuple[str, ...] = ()                                        # of those, sent as seconds before `now`
    enums: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    tokens: tuple[str, ...] = ()
    text: tuple[str, ...] = ()
    letter: Mapping[str, str] = field(default_factory=dict)            # code prefix per identifier field, e.g. {"host": "h"}

    def string_ok(self, name: str, value: str, max_text: int) -> bool:
        if name in self.enums:
            return value in self.enums[name]
        if name in self.tokens:
            return TOKEN.fullmatch(value) is not None
        if name in self.text:
            return 0 < len(value) <= max_text
        return False


@dataclass(frozen=True)
class Profile:
    name: str
    rules: Mapping[str, Rule]             # by evidence kind
    max_text: int = 0                     # longest free-text value allowed; 0 = no free text at all

    def rule(self, kind: str) -> Rule | None:
        return self.rules.get(kind)


@dataclass(frozen=True)
class Need:
    kind: str
    fields: tuple[str, ...]


def facts_only(rules: Mapping[str, Rule]) -> Profile:
    """No free text: numbers, booleans, enumerated words, short tokens, codes."""
    return Profile("facts-only", rules, max_text=0)


def with_excerpts(rules: Mapping[str, Rule], max_text: int = 400) -> Profile:
    """Short text allowed in the fields a rule lists as `text`. Build this only after a person approved it for this scan."""
    return Profile("evidence-with-approval", rules, max_text=max_text)
