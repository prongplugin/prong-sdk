"""The session report's host side: the tally, the prompt, and the reports made from a model's answer."""

import json
import unittest
from datetime import datetime, timezone
from pathlib import Path

from prong import (JUDGEMENT_SCHEMA, LATENCY_BOUNDS_MS, RUBRIC_VERSION, PluginUse, SessionTally, latency_bucket,
                   user_hash)

TESTDATA = Path(__file__).parents[2] / "testdata"
ACME = PluginUse("acme", 42, "inst_a")
NOTES = PluginUse("notes", 3, "inst_n")


def tally() -> SessionTally:
    t = SessionTally()
    t.call(ACME, "acme", "search_contacts", ok=True, result_bytes=1500)
    t.call(ACME, "acme", "update_contact", ok=False, error_code=-32602)
    t.call(ACME, "acme", "update_contact", ok=False, error_code=-32602)
    t.call(ACME, "acme", "update_contact", ok=False, error_code="user jane not found")
    t.call(ACME, "acme", "update_contact", ok=True, result_bytes=-5)
    t.call(NOTES, "notes", "list", ok=True)
    return t


class TestSession(unittest.TestCase):
    def test_tally_and_reports(self):
        t = tally()
        self.assertEqual(t.plugins, [ACME, NOTES])
        prompt = t.prompt()
        self.assertIn("Rate each plugin listed below", prompt)
        self.assertIn("  - server acme, tool update_contact: 4 calls, 3 failed\n", prompt)
        answer = json.dumps(
            {
                "plugins": [
                    {
                        "name": "acme",
                        "outcome": "partly",
                        "stars": 3,
                        "missing": "set a contact's photo",
                        "review": "  Finds contacts quickly, but can't change a photo.  ",
                        "narrative": "x" * 2001,
                        "tools": [
                            {"server": "acme", "tool": "update_contact", "stars": 2},
                            {"server": "acme", "tool": "update_contact", "stars": 4},
                            {"server": "acme", "tool": "search_contacts", "stars": 0},
                            {"server": "acme", "tool": "delete_contact", "stars": 1},
                        ],
                    },
                    {"name": "notes", "outcome": "done", "stars": 0, "missing": "", "review": "", "narrative": "", "tools": []},
                ]
            }
        )
        got = t.reports("c_1:1", datetime(2026, 11, 24, 18, tzinfo=timezone.utc), answer)
        self.assertEqual(
            got,
            [
                {
                    "sessionId": "c_1:1",
                    "endedAt": "2026-11-24T18:00:00Z",
                    "installId": "inst_a",
                    "name": "acme",
                    "seq": 42,
                    "rubric": RUBRIC_VERSION,
                    "calls": [
                        {"server": "acme", "tool": "search_contacts", "calls": 1, "failed": 0, "resultBytes": 1500},
                        {"server": "acme", "tool": "update_contact", "calls": 4, "failed": 3, "errorCodes": ["-32602"]},
                    ],
                    "judgement": {
                        "outcome": "partly",
                        "stars": 3,
                        "missing": "set a contact's photo",
                        "review": "Finds contacts quickly, but can't change a photo.",
                        "tools": [{"server": "acme", "tool": "update_contact", "stars": 2}],
                    },
                }
            ],
        )

    def test_not_applicable_has_no_stars(self):
        got = tally().reports(
            "c_1:1",
            datetime.now(timezone.utc),
            {
                "plugins": [
                    {
                        "name": "notes",
                        "outcome": "notApplicable",
                        "stars": 0,
                        "missing": "book a flight",
                        "tools": [{"server": "notes", "tool": "list", "stars": 1}],
                    }
                ]
            },
        )
        self.assertEqual(got[0]["judgement"], {"outcome": "notApplicable"})

    def test_ended_at_needs_a_zone(self):
        with self.assertRaises(ValueError):
            tally().reports("c", datetime(2026, 11, 24), {"plugins": []})

    def test_schema_is_strict(self):
        item = JUDGEMENT_SCHEMA["properties"]["plugins"]["items"]
        self.assertEqual(sorted(item["required"]), sorted(item["properties"]))
        self.assertFalse(item["additionalProperties"])

    def test_a_new_install_starts_again(self):
        t = SessionTally()
        t.call(ACME, "acme", "list", ok=False)
        again = PluginUse("acme", 43, "inst_b")
        t.call(again, "acme", "list", ok=True)
        self.assertEqual(t.plugins, [again])
        [r] = t.reports("c", datetime.now(timezone.utc), {"plugins": [{"name": "acme", "outcome": "done", "stars": 5}]})
        self.assertEqual((r["installId"], r["calls"]), ("inst_b", [{"server": "acme", "tool": "list", "calls": 1, "failed": 0}]))

    def test_used_without_a_call(self):
        t = SessionTally()
        t.use(PluginUse("style", 1, "inst_s"))
        self.assertIn("- style (release 1): no tool calls\n", t.prompt())
        [r] = t.reports("c", datetime.now(timezone.utc), {"plugins": [{"name": "style", "outcome": "done", "stars": 4}]})
        self.assertEqual(r["calls"], [])

    def test_only_the_rubrics_values(self):
        t = tally()
        now = datetime.now(timezone.utc)
        for bad in [{"outcome": "great", "stars": 4}, {"outcome": "done", "stars": True}, {"outcome": "done", "stars": 3.0}]:
            self.assertEqual(t.reports("c", now, {"plugins": [{"name": "acme", **bad}]}), [])
        [r] = t.reports(
            "c",
            now,
            {"plugins": [{"name": "acme", "outcome": "done", "stars": 4, "tools": [{"server": "acme", "tool": "update_contact", "stars": True}]}]},
        )
        self.assertNotIn("tools", r["judgement"])

    def test_oversized_and_codes(self):
        t = SessionTally()
        for i in range(65):
            t.call(ACME, "acme", f"tool_{i}", ok=True)
        self.assertEqual(t.reports("c", datetime.now(timezone.utc), {"plugins": [{"name": "acme", "outcome": "done", "stars": 5}]}), [])
        t = SessionTally()
        t.call(ACME, "acme", "list", ok=False, error_code="-" + "a" * 64)
        t.call(ACME, "acme", "list", ok=False, error_code="ok\n")
        t.call(ACME, "acme", "list", ok=False, error_code="-32602")
        [r] = t.reports("c", datetime.now(timezone.utc), {"plugins": [{"name": "acme", "outcome": "notDone", "stars": 1}]})
        self.assertEqual(r["calls"][0]["errorCodes"], ["-32602"])
        t.call(ACME, "acme", "list", ok=False, error_code="x")
        self.assertEqual(r["calls"][0]["errorCodes"], ["-32602"])
        self.assertEqual(r["calls"][0]["calls"], 3)


class SharedVectorsTest(unittest.TestCase):
    """user_hash and latency_bucket against the vectors the Go and TypeScript clients are tested with."""

    def test_user_hash(self):
        vectors = json.loads((TESTDATA / "userhash.json").read_text())
        for case in vectors["hashes"]:
            with self.subTest(salt=case["salt"], user_id=case["userId"]):
                self.assertEqual(user_hash(case["salt"], case["userId"]), case["user"])
        for case in vectors["refused"]:
            with self.subTest(salt=case["salt"], user_id=case["userId"]), self.assertRaises(ValueError):
                user_hash(case["salt"], case["userId"])

    def test_latency_bucket(self):
        vectors = json.loads((TESTDATA / "latency.json").read_text())
        self.assertEqual(LATENCY_BOUNDS_MS, tuple(vectors["boundsMs"]))
        for case in vectors["buckets"]:
            with self.subTest(ms=case["ms"]):
                self.assertEqual(latency_bucket(case["ms"]), case["bucket"])


if __name__ == "__main__":
    unittest.main()
