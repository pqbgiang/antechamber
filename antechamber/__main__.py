"""Command line: check a package with the gate, verify a ledger, print a schema.

  python -m antechamber gate package.json [--known known.txt]     exit 1 if the gate would block it (one known value per line in known.txt)
  python -m antechamber verify ledger.jsonl [--key key.bin]       exit 1 if the chain is broken
  python -m antechamber schema evidence                           print the evidence schema
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .gate import Gate
from .ledger import JsonlSink, verify
from .schema import evidence_schema


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="antechamber", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("gate")
    g.add_argument("file")
    g.add_argument("--known")
    v = sub.add_parser("verify")
    v.add_argument("file")
    v.add_argument("--key")
    s = sub.add_parser("schema")
    s.add_argument("what", choices=["evidence"])
    a = ap.parse_args(argv)
    if a.cmd == "gate":
        known = [x for x in Path(a.known).read_text(encoding="utf-8").splitlines() if x.strip()] if a.known else []
        hits = Gate(known).inspect(json.loads(Path(a.file).read_text(encoding="utf-8")))
        for h in hits:
            print(f"{h.check} at {h.path}")
        print("blocked" if hits else "passed")
        return 1 if hits else 0
    if a.cmd == "verify":
        key = Path(a.key).read_bytes() if a.key else None
        r = verify(JsonlSink(a.file).entries(), key)
        print("chain intact" if r.ok else f"broken at line {r.bad_index + 1}: {r.reason}")
        return 0 if r.ok else 1
    print(json.dumps(evidence_schema(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
