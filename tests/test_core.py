import hashlib
import os
import sys
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from antechamber import (CodeCollision, Evidence, Gate, GateBlocked, Need, Pseudonymizer, Resolver, Rule, compact, estimate_tokens, facts_only, project,  # noqa: E402
                         with_excerpts)
from antechamber.testkit import assert_no_leak, canary  # noqa: E402

SALT_A, SALT_B = b"A" * 32, b"B" * 32
RULES = {"finding": Rule(send=("rule", "severity", "line", "host", "service", "first_seen", "note"), identifiers=("host", "service"), times=("first_seen",),
                         tokens=("rule",), enums={"severity": ("critical", "high", "medium", "low")}, text=("note",), letter={"host": "h", "service": "s"})}


def finding(i="e-1", **over):
    facts = {"rule": "sql-injection", "severity": "critical", "line": 184, "host": "prod-pay-01.internal", "service": "payment-api", "first_seen": 1000.0,
             "file": "src/payment/processor.ts", "database": "customer_payments", "key": "sk_live_" + "a1b2c3d4e5f6a7b8c9d0e1f2"}
    facts.update(over)
    return Evidence(id=i, scope="org-1", kind="finding", facts=facts, refs={"path": "src/payment/processor.ts"})


class Pseudonyms(unittest.TestCase):
    def test_stable_inside_a_scope_and_different_across_scopes(self):
        a, a2, b = Pseudonymizer(SALT_A), Pseudonymizer(SALT_A), Pseudonymizer(SALT_B)
        self.assertEqual(a.code("h", "prod-pay-01.internal"), a2.code("h", "prod-pay-01.internal"))
        self.assertNotEqual(a.code("h", "prod-pay-01.internal"), b.code("h", "prod-pay-01.internal"))
        self.assertNotEqual(a.code("h", "x"), a.code("s", "x"))
        self.assertTrue(a.code("h", "x").startswith("h") and len(a.code("h", "x")) == 9)

    def test_bad_salt_and_length_are_refused(self):
        with self.assertRaises(ValueError):
            Pseudonymizer(b"short")
        with self.assertRaises(ValueError):
            Pseudonymizer(SALT_A, length=3)

    def test_a_collision_is_refused_not_merged(self):
        p = Pseudonymizer(SALT_A, length=6)
        r = Resolver(p)
        seen = {}
        with self.assertRaises(CodeCollision):
            for i in range(200_000):                       # 30 bits: a collision turns up well inside this many values
                v = f"host-{i}"
                c = r.learn("h", v)
                seen[c] = v

    def test_a_resolver_is_rebuilt_from_evidence(self):
        profile = facts_only(RULES)
        first = Resolver(Pseudonymizer(SALT_A))
        code = project([finding()], profile, first, now=1100.0).items[0]["host"]
        later = Resolver(Pseudonymizer(SALT_A))             # a new process, no memory of the run
        self.assertIsNone(later.resolve(code))
        later.learn_evidence(finding(), profile)
        self.assertEqual(later.resolve(code), "prod-pay-01.internal")


class Projection(unittest.TestCase):
    def setUp(self):
        self.res = Resolver(Pseudonymizer(SALT_A))

    def test_allowlist_keeps_facts_replaces_names_drops_the_rest(self):
        pkg = project([finding()], facts_only(RULES), self.res, now=1100.0)
        item = pkg.items[0]
        self.assertEqual((item["rule"], item["severity"], item["line"], item["first_seen_ago_s"]), ("sql-injection", "critical", 184, 100))
        for gone in ("file", "database", "key", "note"):
            self.assertNotIn(gone, item)
        self.assertEqual(self.res.resolve(item["host"]), "prod-pay-01.internal")
        self.assertEqual((pkg.replaced, pkg.dropped), (2, 3))
        self.assertEqual(sorted(pkg.dropped_names), ["database", "file", "key"])      # names of dropped fields, never values

    def test_an_exact_time_is_never_sent_without_now(self):
        pkg = project([finding()], facts_only(RULES), self.res)
        self.assertNotIn("first_seen", pkg.items[0])
        self.assertNotIn("first_seen_ago_s", pkg.items[0])
        self.assertIn("first_seen", pkg.dropped_names)

    def test_strings_need_a_declared_form(self):
        undeclared = {"finding": Rule(send=("tag",))}
        self.assertNotIn("tag", project([finding(tag="db-password-hunter2")], facts_only(undeclared), self.res).items[0])
        self.assertNotIn("severity", project([finding(severity="catastrophic")], facts_only(RULES), self.res, now=1.0).items[0])    # not in the enum
        self.assertNotIn("rule", project([finding(rule="has spaces and punctuation!")], facts_only(RULES), self.res, now=1.0).items[0])  # not a token

    def test_free_text_only_in_the_approved_profile(self):
        ev = finding(note="token handling fails in the payment path")
        self.assertNotIn("note", project([ev], facts_only(RULES), self.res, now=1.0).items[0])
        self.assertEqual(project([ev], with_excerpts(RULES, 60), self.res, now=1.0).items[0]["note"], "token handling fails in the payment path")
        self.assertNotIn("note", project([finding(note="x" * 80)], with_excerpts(RULES, 60), self.res, now=1.0).items[0])

    def test_unknown_kind_is_not_sent(self):
        other = Evidence(id="x", scope="org-1", kind="secret", facts={"value": "hunter2"})
        pkg = project([other], facts_only(RULES), self.res)
        self.assertEqual((pkg.items, pkg.dropped), ([], 1))

    def test_needs_say_not_enough_evidence(self):
        pkg = project([finding(severity="unknown")], facts_only(RULES), self.res, needs=[Need("finding", ("severity", "rule"))], now=1.0)
        self.assertEqual((pkg.enough, pkg.missing), (False, ["finding.severity"]))

    def test_one_package_never_mixes_scopes(self):
        with self.assertRaises(ValueError):
            project([finding(), Evidence(id="e-9", scope="org-2", kind="finding", facts={})], facts_only(RULES), self.res)

    def test_the_hash_is_stable_and_changes_with_content(self):
        a, b = (project([finding()], facts_only(RULES), self.res, now=1100.0) for _ in range(2))
        c = project([finding(line=185)], facts_only(RULES), self.res, now=1100.0)
        self.assertEqual(a.hash, b.hash)
        self.assertNotEqual(a.hash, c.hash)

    def test_max_items_truncates_and_says_so(self):
        pkg = project([finding(f"e-{i}") for i in range(5)], facts_only(RULES), self.res, now=1.0, max_items=2)
        self.assertEqual((len(pkg.items), pkg.truncated), (2, True))

    def test_compact_text_is_smaller_than_json(self):
        import json
        pkg = project([finding(f"e-{i}", line=i) for i in range(20)], facts_only(RULES), self.res, now=1100.0)
        text = compact(pkg)
        self.assertLess(estimate_tokens(text), estimate_tokens(json.dumps(pkg.as_dict())) * 0.6)
        self.assertIn("finding: id|rule|severity|line|host|service|first_seen_ago_s", text)


class GateChecks(unittest.TestCase):
    def test_known_value_in_any_form_blocks(self):
        import base64
        secret = "Tr0ub4dor-internal-host.corp"
        for form in (secret, secret.upper(), base64.b64encode(secret.encode()).decode()):
            with self.assertRaises(GateBlocked):
                Gate([secret]).check({"items": [{"detail": f"see {form} for more"}]})

    def test_a_replaced_name_cannot_come_back_through_another_field(self):
        res = Resolver(Pseudonymizer(SALT_A))
        with self.assertRaises(GateBlocked):               # no known values given: the projection teaches the gate the names it just replaced
            project([finding(note="calls prod-pay-01.internal directly")], with_excerpts(RULES), res, now=1.0, gate=Gate())

    def test_secret_shapes_block(self):
        for text in ("sk_live_" + "a1b2c3d4e5f6a7b8c9d0e1f2", "ghp_" + "A1b2C3d4" * 5, "AKIA" + "ABCDEFGHIJKLMNOP", "Bearer abcdefghijklmnop1234",
                     "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijk", "-----BEGIN RSA PRIVATE KEY-----"):
            with self.assertRaises(GateBlocked, msg=text):
                Gate().check({"x": text})

    def test_plain_text_secrets_in_a_sentence_block(self):
        for text in ("the password is Tr0ub4dor&3", 'api_key = "Zx81-qq92-pL"', "token: 8f3k2Lm9Qa"):
            self.assertTrue(Gate().inspect({"x": text}), text)
        self.assertFalse(Gate().inspect({"x": "token: [removed]", "y": "the token count is high", "z": "password: ********"}))

    def test_high_entropy_blocks_but_words_codes_and_digests_pass(self):
        with self.assertRaises(GateBlocked):
            Gate().check({"x": "q9Zr7LmV2xTb8KpW4nYc6JdH3sFg1AeU"})
        sha = hashlib.sha1(b"x").hexdigest()
        ok = {"rule": "sql-injection", "host": "hv3k2m1q", "text": "the quick brown fox jumps over the lazy dog", "commit": sha, "uuid": str(uuid.uuid4()),
              "digest": "sha256:" + hashlib.sha256(b"y").hexdigest(), "url": f"https://example.com/org/repo/commit/{sha}", "path": "src/payment/processors/stripe_hook.ts"}
        self.assertEqual(Gate().inspect(ok), [])
        self.assertTrue(Gate(allow_hex_digests=False).inspect({"commit": sha}))

    def test_random_uuids_never_block(self):
        self.assertEqual([i for i in range(500) if Gate().inspect({"id": str(uuid.uuid4())})], [])
        self.assertTrue(Gate().inspect({"id": "q9Zr7LmV2xTb8KpW4nYc6JdH3sFg1AeU"}))     # but a random token of the same length still does

    def test_short_known_values_are_counted_not_silently_lost(self):
        g = Gate(["abc", "long-enough-secret"])
        self.assertEqual(g.skipped_known, 1)
        self.assertTrue(g.inspect({"x": "has long-enough-secret inside"}))

    def test_hits_name_the_place_not_the_value(self):
        hits = Gate().inspect({"items": [{"a": "ok"}, {"b": "ghp_" + "Z9y8X7w6" * 5}]})
        self.assertEqual([(h.check, h.path) for h in hits], [("github-token", "$.items[1].b")])


class NothingLeaks(unittest.TestCase):
    def test_planted_markers_never_reach_the_package(self):
        marks = [canary(i) for i in range(6)]
        ev = Evidence(id="e-7", scope="org-1", kind="finding",
                      facts={"rule": "xss", "severity": "high", "line": 3, "host": marks[0], "service": marks[1], "file": marks[2], "note": marks[3],
                             "detail": {"deep": marks[4]}, "tags": [marks[5]]}, refs={"path": marks[2], "owner": marks[3]})
        res = Resolver(Pseudonymizer(SALT_A))
        pkg = project([ev], facts_only(RULES), res, now=10.0, gate=Gate(marks))
        assert_no_leak(pkg, marks)
        self.assertEqual(res.resolve(pkg.items[0]["host"]), marks[0])

    def test_a_marker_that_slips_into_an_allowed_field_blocks_the_call(self):
        mark = canary(3)
        with self.assertRaises(GateBlocked):
            project([finding(note=mark)], with_excerpts(RULES), Resolver(Pseudonymizer(SALT_A)), now=1.0, gate=Gate([mark]))


if __name__ == "__main__":
    unittest.main()
