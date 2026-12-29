"""Policy: how much an agent may be given. The strictest of every input wins, and a request that policy refuses is not an error, it takes the rules path.

Levels: OFF (no model at all), FACTS (a facts-only package), APPROVAL (a package with short text, only after a person approved it for this scan). An operator
sets a ceiling, an organization chooses, a kind of data may cap itself (secrets are never agent-eligible), and a pin can force a level for a while."""
from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum


class Level(IntEnum):
    OFF = 0
    FACTS = 1
    APPROVAL = 2


PROFILE_NAMES = {Level.OFF: "off", Level.FACTS: "facts-only", Level.APPROVAL: "evidence-with-approval"}


@dataclass(frozen=True)
class Decision:
    level: Level
    reason: str

    @property
    def model_allowed(self) -> bool:
        return self.level > Level.OFF

    @property
    def profile_name(self) -> str:
        return PROFILE_NAMES[self.level]


def effective(*, ceiling: Level = Level.APPROVAL, choice: Level = Level.OFF, kind_max: Level = Level.APPROVAL, pin: Level | None = None,
              approved: bool = False) -> Decision:
    """The decision for one piece of work. `choice` defaults to OFF: agents are something a customer switches on."""
    inputs = [("the platform ceiling", Level(ceiling)), ("the organization's choice", Level(choice)), ("this kind of data", Level(kind_max))]
    if pin is not None:
        inputs.append(("a pin", Level(pin)))
    limit_name, limit = min(inputs, key=lambda x: x[1])
    if limit == Level.APPROVAL and not approved:
        return Decision(Level.FACTS, "a person has not approved text for this scan")
    return Decision(limit, f"limited by {limit_name}" if limit < Level.APPROVAL else "no limit applies")
