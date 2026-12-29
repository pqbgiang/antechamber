"""Stable, short codes for names, made with a secret salt that belongs to one scope.

`code("h", "prod-pay-01.internal")` is the same every time inside the scope and different in every other scope (different salt), so an agent can see that
two findings hit the same host while nothing links one scope to another. There is no stored table to leak: the real value is found again by plain code
(`Resolver`), built from the scope's own evidence. Deleting the salt makes every past code unlinkable for good.

Codes are 8 base32 characters (40 bits). Two different values that share a code would silently merge in the agent's eyes, so the resolver **refuses**
(`CodeCollision`) instead; use a longer code (`Pseudonymizer(salt, length=12)`) for a very large scope."""
from __future__ import annotations

import base64
import hashlib
import hmac


class CodeCollision(Exception):
    pass


class Pseudonymizer:
    def __init__(self, salt: bytes, length: int = 8):
        if len(salt) < 16:
            raise ValueError("the salt must be at least 16 random bytes")
        if not 6 <= length <= 26:
            raise ValueError("the code length is 6 to 26 characters")
        self._salt, self.length = bytes(salt), length

    def code(self, letter: str, value: str, length: int | None = None) -> str:
        mac = hmac.new(self._salt, f"{letter}|{value}".encode(), hashlib.sha256).digest()
        return letter + base64.b32encode(mac).decode().lower().rstrip("=")[: length or self.length]


class Resolver:
    """Trusted side only. Learns codes while projecting, or is rebuilt from the scope's evidence; the agent never holds one."""

    def __init__(self, pseudonymizer: Pseudonymizer):
        self._p = pseudonymizer
        self._seen: dict[str, str] = {}

    def learn(self, letter: str, value: str) -> str:
        c = self._p.code(letter, value)
        had = self._seen.get(c)
        if had is not None and had != value:
            raise CodeCollision(f"two different values share the code {c}: use a longer code")
        self._seen[c] = value
        return c

    def learn_evidence(self, evidence, profile) -> None:
        """Re-learn the identifier fields of evidence (for example after a restart) so codes in an old result can be resolved."""
        rule = profile.rule(evidence.kind)
        if rule is None:
            return
        for name in rule.identifiers:
            v = evidence.facts.get(name)
            if isinstance(v, str):
                self.learn(rule.letter.get(name, name[:1]), v)

    def resolve(self, code: str) -> str | None:
        return self._seen.get(code)

    def values(self) -> list[str]:
        return list(self._seen.values())
