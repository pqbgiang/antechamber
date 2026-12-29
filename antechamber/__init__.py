"""antechamber: facts, not files. The room before the agent, where evidence is prepared so a model sees what it needs and nothing else.

Standard library only. Evidence and profiles, stable codes, projection, egress gate, compact rendering, policy, hash-chained ledger with trace back, SARIF in,
JSON Schema / OpenTelemetry / PROV out, and a test kit. See README.md."""
from .evidence import Evidence
from .gate import Gate, GateBlocked, Hit
from .ledger import JsonlSink, Ledger, MemorySink, Verdict, verify
from .policy import Decision, Level, effective
from .profile import Need, Profile, Rule, facts_only, with_excerpts
from .project import Package, project
from .pseudonym import CodeCollision, Pseudonymizer, Resolver
from .render import compact, estimate_tokens
from .trace import Hop, Viewer, calls_using, walk

__all__ = ["CodeCollision", "Decision", "Evidence", "Gate", "GateBlocked", "Hit", "Hop", "JsonlSink", "Ledger", "Level", "MemorySink", "Need", "Package", "Profile",
           "Pseudonymizer", "Resolver", "Rule", "Verdict", "Viewer", "calls_using", "compact", "effective", "estimate_tokens", "facts_only", "project", "verify",
           "walk", "with_excerpts"]
__version__ = "0.2.0"
