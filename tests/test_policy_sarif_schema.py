import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from antechamber import Level, Pseudonymizer, Resolver, effective, facts_only, project, with_excerpts  # noqa: E402
from antechamber.sarif import RULES, from_sarif  # noqa: E402
from antechamber.schema import evidence_schema, package_schema  # noqa: E402
from antechamber.testkit import ab_compare, validate  # noqa: E402

SARIF = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "semgrep", "rules": [{"id": "sqli", "properties": {"security-severity": "9.1"}}]}},
         "results": [{"ruleId": "sqli", "level": "error", "message": {"text": "user input reaches the query for customer_payments"},
                      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/payment/processor.ts"}, "region": {"startLine": 184, "snippet": {"text": "db.query(req.body.id)"}}}}]},
                     {"ruleId": "xss", "level": "warning", "message": {"text": "unescaped output"},
                      "locations": [{"physicalLocation": {"artifactLocation": {"uri": "web/app.js"}, "region": {"startLine": 7}}}]},
                     {"ruleId": "note-only", "level": "note", "message": {"text": "style"}}]}]}


class Policy(unittest.TestCase):
    def test_default_is_off_because_agents_are_switched_on(self):
        d = effective()
        self.assertEqual((d.level, d.model_allowed, d.profile_name), (Level.OFF, False, "off"))

    def test_the_strictest_input_wins_and_says_why(self):
        d = effective(ceiling=Level.APPROVAL, choice=Level.APPROVAL, kind_max=Level.FACTS, approved=True)
        self.assertEqual((d.level, d.reason), (Level.FACTS, "limited by this kind of data"))
        self.assertEqual(effective(ceiling=Level.OFF, choice=Level.APPROVAL, approved=True).level, Level.OFF)
        self.assertEqual(effective(choice=Level.APPROVAL, pin=Level.FACTS, approved=True).reason, "limited by a pin")

    def test_text_needs_a_persons_approval(self):
        d = effective(choice=Level.APPROVAL)
        self.assertEqual((d.level, d.profile_name), (Level.FACTS, "facts-only"))
        self.assertEqual(effective(choice=Level.APPROVAL, approved=True).profile_name, "evidence-with-approval")

    def test_an_organization_cannot_go_beyond_the_ceiling(self):
        self.assertEqual(effective(ceiling=Level.FACTS, choice=Level.APPROVAL, approved=True).level, Level.FACTS)


class Sarif(unittest.TestCase):
    def test_findings_become_evidence_with_text_kept_on_the_trusted_side(self):
        ev = from_sarif(SARIF, "org-1")
        self.assertEqual([e.facts["severity"] for e in ev], ["critical", "medium", "low"])
        self.assertEqual((ev[0].facts["rule"], ev[0].facts["line"], ev[0].facts["file"]), ("sqli", 184, "src/payment/processor.ts"))
        self.assertIn("customer_payments", ev[0].refs["message"])
        self.assertNotIn("message", ev[0].facts)
        self.assertEqual(from_sarif(SARIF, "org-1")[0].id, ev[0].id)                # stable ids

    def test_the_default_rules_send_no_message_and_replace_the_file(self):
        ev = from_sarif(SARIF, "org-1")
        pkg = project(ev, facts_only(RULES), Resolver(Pseudonymizer(b"s" * 32)), now=1.0)
        blob = json.dumps(pkg.as_dict())
        for secret in ("customer_payments", "processor.ts", "db.query"):
            self.assertNotIn(secret, blob)
        self.assertEqual(pkg.items[0]["severity"], "critical")
        self.assertTrue(pkg.items[0]["file"].startswith("f"))


class Schema(unittest.TestCase):
    def test_a_projected_package_conforms_to_its_schema(self):
        profile = facts_only(RULES)
        pkg = project(from_sarif(SARIF, "org-1"), profile, Resolver(Pseudonymizer(b"s" * 32)), now=1.0)
        self.assertEqual(validate(pkg.as_dict(), package_schema(profile)), [])

    def test_a_package_with_an_extra_field_or_wrong_value_does_not(self):
        profile = facts_only(RULES)
        pkg = project(from_sarif(SARIF, "org-1"), profile, Resolver(Pseudonymizer(b"s" * 32)), now=1.0).as_dict()
        pkg["items"][0]["file_path"] = "src/x.ts"
        self.assertTrue(validate(pkg, package_schema(profile)))
        pkg["items"][0].pop("file_path")
        pkg["items"][0]["severity"] = "catastrophic"
        self.assertTrue(validate(pkg, package_schema(profile)))

    def test_text_fields_appear_only_in_the_approved_schema(self):
        from antechamber import Rule
        rules = {"finding": Rule(send=("note",), text=("note",))}
        self.assertNotIn("note", package_schema(facts_only(rules))["properties"]["items"]["items"]["oneOf"][0]["properties"])
        self.assertIn("note", package_schema(with_excerpts(rules, 50))["properties"]["items"]["items"]["oneOf"][0]["properties"])

    def test_evidence_schema_is_valid_json(self):
        json.dumps(evidence_schema())


class AB(unittest.TestCase):
    def test_agreement_and_misses_are_counted(self):
        cases = [1, 2, 3, 4]
        ref = lambda c: {"detected": c != 4, "severity": "high", "affected": ["a", "b"]}
        prot = lambda c: {"detected": c not in (2, 4), "severity": "high" if c != 3 else "low", "affected": ["b", "a"]}
        r = ab_compare(cases, ref, prot)
        self.assertEqual(r["false_negatives"], [1])
        self.assertEqual(r["agreement"], {"detected": 0.75, "severity": 0.75, "affected": 1.0})
        self.assertEqual(r["false_positives"], [])


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-m", "antechamber", *args], cwd=ROOT, capture_output=True, text=True)

    def test_gate_and_verify_commands(self):
        with tempfile.TemporaryDirectory() as d:
            good, bad, known = (os.path.join(d, n) for n in ("good.json", "bad.json", "known.txt"))
            Path(good).write_text(json.dumps({"items": [{"rule": "xss"}]}), encoding="utf-8")
            Path(bad).write_text(json.dumps({"items": [{"rule": "see internal-host.corp"}]}), encoding="utf-8")
            open(known, "w").write("internal-host.corp\n")
            self.assertEqual(self.run_cli("gate", good, "--known", known).returncode, 0)
            r = self.run_cli("gate", bad, "--known", known)
            self.assertEqual(r.returncode, 1)
            self.assertIn("known-value at $.items[0].rule", r.stdout)
            from antechamber import JsonlSink, Ledger
            path = os.path.join(d, "l.jsonl")
            Ledger(JsonlSink(path)).append(agent="a", job="j")
            self.assertEqual(self.run_cli("verify", path).returncode, 0)
            Path(path).write_text(Path(path).read_text(encoding="utf-8").replace('"agent":"a"', '"agent":"b"'), encoding="utf-8")
            self.assertEqual(self.run_cli("verify", path).returncode, 1)


class Example(unittest.TestCase):
    def test_the_quickstart_runs_end_to_end(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "examples", "quickstart.py")], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("chain intact", r.stdout)
        self.assertNotIn("processor.ts", r.stdout.split("-- the person sees --")[0])


if __name__ == "__main__":
    unittest.main()
