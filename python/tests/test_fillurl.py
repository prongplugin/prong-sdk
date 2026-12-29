"""fill_url against the vectors Go's plan.FillURL and the TypeScript client's fillUrl are tested with."""

import json
import unittest
from pathlib import Path

from prong import UrlPolicyError, fill_url

VECTORS = json.loads((Path(__file__).parents[2] / "testdata" / "fillurl.json").read_text())


class FillUrlTest(unittest.TestCase):
    def test_vectors(self):
        plan = VECTORS["plan"]
        for case in VECTORS["cases"]:
            with self.subTest(server=case["server"], values=case["values"]):
                if "url" in case:
                    self.assertEqual(fill_url(plan, case["server"], case["values"]), case["url"])
                    continue
                with self.assertRaises(UrlPolicyError) as raised:
                    fill_url(plan, case["server"], case["values"])
                self.assertIn(case["error"], str(raised.exception))
                for value in case["values"].values():
                    if value:
                        self.assertNotIn(value, str(raised.exception))


if __name__ == "__main__":
    unittest.main()
