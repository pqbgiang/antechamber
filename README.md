# antechamber

**Facts, not files.** Prepare evidence for an AI agent so it sees what it needs and nothing else, check every send, and keep a tamper-evident record that lets the right person trace any result back to its source.

- Standard library only. No I/O, no network, no dependencies. Python 3.10+.
- Version 0.2 (beta): the API may still change before 1.0. Apache-2.0.

## Why
Hiding names in raw text is a filter, and filters miss. A single leaked key is the failure. So antechamber works the other way round: build small, typed **evidence** on the trusted side, send only an **allowlist** of it, and **block the whole package** if anything that should not leave is still there.

```
raw data -> collectors -> Evidence (facts to maybe send, refs to keep) -> project (allowlist, codes) -> gate -> package -> agent / model
                                         \-> ledger (one chained line per call) -> trace back: result -> evidence -> source
```

## What is in it
| Piece | What it does |
|---|---|
| `Evidence` | A typed record. `facts` are candidates for a package. `refs` (real names, paths, messages) are kept on the trusted side and never sent. |
| `Rule`, `Profile` | An allowlist per kind of evidence. Numbers and booleans pass; a **string** passes only if its field is declared an enum, a short token, or approved text. Identifiers become codes; times become "seconds ago". |
| `Pseudonymizer`, `Resolver` | Short stable codes (`HMAC(salt, value)`): the same name gives the same code inside one scope and a different one in every other. No stored table. A collision is refused, never merged. |
| `project()` | Evidence in, a `Package` out: kept, dropped and replaced counts, the names (not values) of dropped fields, `needs` checks ("not enough evidence"), a hash. |
| `Gate` | The last check. Blocks on the scope's known values (also base64 and URL-encoded), secret shapes, `password is ...` text and high-entropy strings. UUIDs and hex digests are exempt. It never repairs a package. |
| `compact()` | The same package as a small text table: far fewer tokens than JSON. |
| `effective()` | Policy: the strictest of platform ceiling, customer choice, kind of data and a pin. Off by default. |
| `Ledger`, `verify()` | One hash-chained line per model call (counts and hashes, never content), optionally HMAC-signed. File or memory sinks. |
| `walk()`, `calls_using()` | Trace back, role-aware: an agent sees result and evidence ids, a person in the scope also sees the source, anyone else sees nothing. |
| `sarif.from_sarif()` | SARIF 2.1.0 findings in (Semgrep, CodeQL, gitleaks, ...), with a ready allowlist. |
| `schema`, `otel`, `prov` | JSON Schema for evidence and for what a profile can produce; OpenTelemetry-style spans (`gen_ai.*`, experimental upstream); W3C PROV-JSON lineage. |
| `testkit` | Plant canaries and assert none leak; a small schema validator; an A/B comparison of a reference analysis against a protected one. |
| `python -m antechamber` | `gate` a JSON file, `verify` a ledger, print a schema. |

## Example
```python
import os
from antechamber import (Gate, Ledger, Level, Pseudonymizer, Resolver, Viewer, compact, effective, facts_only, project, walk)
from antechamber.sarif import RULES, from_sarif

evidence = from_sarif(sarif_log, scope="customer-1")                 # scanner output in
decision = effective(choice=Level.FACTS)                             # the customer switched agents on, facts only
resolver = Resolver(Pseudonymizer(salt))                             # salt: 16+ random bytes, one per scope; keep it, deleting it unlinks all codes
package = project(evidence, facts_only(RULES), resolver, now=time.time(), gate=Gate(known_values=my_secrets))
prompt = compact(package)                                            # send this, not the files
ledger.append(agent="analyst", job="writeup", provider="p", model="m", report=package.report(), result_id="r-1")
walk(ledger.sink.entries(), "r-1", lookup, Viewer("customer-1", "person"))     # result -> evidence -> real source
```
A runnable version is in [`examples/quickstart.py`](examples/quickstart.py). A page with live demos is in [`docs/`](docs/isolation.html).

## What it does not claim
It cannot prove a model provider is safe, and it cannot promise that nothing can be inferred from a package (a rare version string or an exact time can identify a customer; the library drops exact times and free text by default). A pattern gate cannot find a plain, low-entropy secret it was never told about: **feed the gate every secret you hold.** It limits and checks what is sent, and gives you a way to test that: plant markers, then assert none come out.

## Status of the standards
SARIF in, JSON Schema, OpenTelemetry (experimental attribute names) and W3C PROV out are implemented. CycloneDX and an OWASP LLM Top 10 mapping are not.

## Develop
```
python -m unittest discover -s tests -v
python examples/quickstart.py
```
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).
