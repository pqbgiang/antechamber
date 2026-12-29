"""End to end in about 40 lines: scanner output in, a checked package out, one ledger line per call, and a trace back. No model is called: `fake_model` stands in."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from antechamber import (Gate, GateBlocked, Ledger, Level, Pseudonymizer, Resolver, Viewer, compact, effective, facts_only, project, verify, walk)  # noqa: E402
from antechamber.sarif import RULES, from_sarif  # noqa: E402

SARIF = {"runs": [{"tool": {"driver": {"name": "semgrep"}}, "results": [
    {"ruleId": "sql-injection", "level": "error", "message": {"text": "user input reaches db.query in the payments database"},
     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/payment/processor.ts"}, "region": {"startLine": 184}}}]}]}]}


def fake_model(prompt: str) -> str:
    """Stands in for a real model: it reads the compact table by column name, as a model would."""
    lines = prompt.split("\n")
    row = dict(zip(lines[1].split(": ", 1)[1].split("|"), lines[2].split("|")))
    return f"A {row['severity']} {row['rule']} finding was reported by {row['tool']} in file {row['file']}, line {row['line']}."


evidence = from_sarif(SARIF, scope="customer-1")
by_id = {e.id: e for e in evidence}
decision = effective(choice=Level.FACTS)                                   # the customer switched agents on, facts only
resolver, ledger = Resolver(Pseudonymizer(os.urandom(32))), Ledger(key=b"k" * 32)

try:
    package = project(evidence, facts_only(RULES), resolver, now=0, gate=Gate(known_values=["payments database"]))
    answer = fake_model(compact(package))
    ledger.append(agent="analyst", job="writeup", provider="demo", model="fake", report=package.report(), tokens_in=60, tokens_out=12, result_id="r-1")
except GateBlocked as blocked:
    ledger.append(agent="analyst", job="writeup", outcome="blocked", blocked_checks=[h.check for h in blocked.hits])
    raise SystemExit("blocked: " + str(blocked))

print("-- the agent sees --")
print(compact(package))
print("answer:", answer)
print("ledger:", "chain intact" if verify(ledger.sink.entries(), b"k" * 32).ok else "BROKEN")
print("-- the person sees --")
for hop in walk(ledger.sink.entries(), "r-1", by_id.get, Viewer("customer-1", "person")):
    print(hop.name, hop.data)
