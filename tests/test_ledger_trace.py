import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from antechamber import Evidence, JsonlSink, Ledger, MemorySink, Viewer, calls_using, verify, walk  # noqa: E402
from antechamber.otel import span  # noqa: E402
from antechamber.prov import to_prov  # noqa: E402

REPORT = {"scope": "org-1", "profile": "facts-only", "kept": 6, "dropped": 3, "replaced": 2, "package_hash": "abc123", "evidence_ids": ["e-1", "e-2"]}
EV = {"e-1": Evidence("e-1", "org-1", "finding", refs={"path": "src/a.ts", "line": 3}), "e-2": Evidence("e-2", "org-1", "finding", refs={"path": "src/b.ts"})}


def make(n=3, key=None):
    t = iter(range(1000, 2000))
    led = Ledger(MemorySink(), key=key, clock=lambda: next(t))
    for i in range(n):
        led.append(agent="analyst", job="writeup", provider="p", model="m", report=REPORT, tokens_in=100 + i, tokens_out=20, result_id=f"r-{i}")
    return led


class Chain(unittest.TestCase):
    def test_an_untouched_chain_verifies(self):
        self.assertTrue(make().verify().ok)

    def test_a_changed_line_breaks_the_chain_at_that_line(self):
        led = make(4)
        e = led.sink.entries()
        e[1]["tokens_in"] = 1
        v = verify(e)
        self.assertEqual((v.ok, v.bad_index), (False, 1))

    def test_a_removed_or_reordered_line_is_found(self):
        e = make(4).sink.entries()
        self.assertEqual(verify(e[:1] + e[2:]).bad_index, 1)
        self.assertFalse(verify([e[1], e[0]] + e[2:]).ok)

    def test_a_rewritten_chain_needs_the_key(self):
        key = b"k" * 32
        good = make(3, key)
        self.assertTrue(good.verify().ok)
        forged = make(3)                                     # someone rebuilds a perfectly chained file without the key
        self.assertFalse(verify(forged.sink.entries(), key).ok)

    def test_no_content_is_recorded(self):
        line = make(1).sink.entries()[0]
        self.assertEqual(set(line) - {"sig"}, {"seq", "prev", "at", "scope", "agent", "job", "provider", "model", "outcome", "profile", "kept", "dropped", "replaced",
                                             "package_hash", "evidence_ids", "result_id", "blocked_checks", "tokens_in", "tokens_out", "hash"})

    def test_a_file_sink_continues_a_chain_across_restarts(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "ledger.jsonl")
            Ledger(JsonlSink(path)).append(agent="a", job="j", report=REPORT)
            Ledger(JsonlSink(path)).append(agent="a", job="j", report=REPORT)
            entries = JsonlSink(path).entries()
            self.assertEqual([e["seq"] for e in entries], [0, 1])
            self.assertTrue(verify(entries).ok)
            lines = Path(path).read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 2)
            json.loads(lines[0])

    def test_a_blocked_call_is_recorded_with_the_checks_that_blocked_it(self):
        led = Ledger()
        e = led.append(agent="a", job="j", report=REPORT, outcome="blocked", blocked_checks=["entropy", "known-value", "entropy"])
        self.assertEqual((e["outcome"], e["blocked_checks"]), ("blocked", ["entropy", "known-value"]))


class Tracing(unittest.TestCase):
    def setUp(self):
        self.entries = make(2).sink.entries()

    def test_a_person_in_the_scope_sees_all_three_hops(self):
        hops = walk(self.entries, "r-1", EV.get, Viewer("org-1", "person"))
        self.assertEqual([h.visible for h in hops], [True, True, True])
        self.assertEqual(hops[2].data["e-1"]["path"], "src/a.ts")

    def test_an_agent_never_sees_the_source(self):
        hops = walk(self.entries, "r-1", EV.get, Viewer("org-1", "agent"))
        self.assertEqual([h.visible for h in hops], [True, True, False])
        self.assertEqual(hops[1].data, ["e-1", "e-2"])

    def test_another_scope_learns_nothing(self):
        hops = walk(self.entries, "r-1", EV.get, Viewer("org-2", "person"))
        self.assertEqual([h.visible for h in hops], [False, False, False])
        self.assertEqual(walk(self.entries, "r-nope", EV.get, Viewer("org-1", "person"))[0].visible, False)

    def test_evidence_from_another_scope_is_not_resolved(self):
        foreign = {"e-1": Evidence("e-1", "org-9", "finding", refs={"path": "secret"}), "e-2": EV["e-2"]}
        hops = walk(self.entries, "r-0", foreign.get, Viewer("org-1", "person"))
        self.assertEqual(sorted(hops[2].data), ["e-2"])

    def test_which_calls_used_a_piece_of_evidence(self):
        self.assertEqual([e["result_id"] for e in calls_using(self.entries, "e-2")], ["r-0", "r-1"])
        self.assertEqual(calls_using(self.entries, "e-404"), [])


class Exports(unittest.TestCase):
    def test_an_otel_span_has_the_call_and_no_content(self):
        e = make(1).sink.entries()[0]
        s = span(e)
        attrs = {a["key"]: a["value"] for a in s["attributes"]}
        self.assertEqual(attrs["gen_ai.usage.input_tokens"], {"intValue": "100"})
        self.assertEqual(attrs["antechamber.package_hash"], {"stringValue": "abc123"})
        self.assertEqual((len(s["traceId"]), len(s["spanId"]), s["status"]["code"]), (32, 16, "STATUS_CODE_OK"))

    def test_prov_links_result_to_package_to_evidence(self):
        doc = to_prov(make(1).sink.entries())
        self.assertIn("ac:evidence-e-1", doc["entity"])
        derived = list(doc["wasDerivedFrom"].values())
        self.assertEqual({d["prov:usedEntity"] for d in derived}, {"ac:evidence-e-1", "ac:evidence-e-2"})
        self.assertEqual(len(doc["used"]), 1)


if __name__ == "__main__":
    unittest.main()
