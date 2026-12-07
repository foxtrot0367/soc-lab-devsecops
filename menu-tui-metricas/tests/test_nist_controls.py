import json
import os
import subprocess
import sys
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import cybersecurity_metric as cm  # noqa: E402

FUNCTIONS = {"Govern", "Identify", "Protect", "Detect", "Respond", "Recover"}
PREFIX = {"GOV": "Govern", "ID": "Identify", "PR": "Protect", "DE": "Detect", "RS": "Respond", "RC": "Recover"}


def fake_checks(passing, total):
    return [(f"X-{i}", f"c{i}", "Govern", 1, (lambda ok=i < passing: (ok, "d"))) for i in range(total)]


class TestControlCatalog(unittest.TestCase):
    def test_there_are_21_controls(self):
        self.assertEqual(len(cm.CHECKS), 21)

    def test_ids_are_unique(self):
        ids = [c[0] for c in cm.CHECKS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_control_belongs_to_a_nist_function(self):
        for cid, _name, cat, _w, _fn in cm.CHECKS:
            self.assertIn(cat, FUNCTIONS, cid)

    def test_all_six_functions_are_covered(self):
        self.assertEqual({c[2] for c in cm.CHECKS}, FUNCTIONS)

    def test_id_prefix_matches_category(self):
        for cid, _name, cat, _w, _fn in cm.CHECKS:
            self.assertEqual(PREFIX[cid.split("-")[0]], cat, cid)

    def test_weights_are_positive_integers_and_callables(self):
        for cid, _name, _cat, w, fn in cm.CHECKS:
            self.assertIsInstance(w, int, cid)
            self.assertGreater(w, 0, cid)
            self.assertTrue(callable(fn), cid)


class TestScoring(unittest.TestCase):
    def test_demo_mode_scores_100(self):
        r = cm.compute(demo=True)
        self.assertEqual((r["score"], r["status"]), (100, "EXCELENTE"))
        self.assertEqual(r["earned"], r["total"])
        self.assertTrue(all(c["passed"] for c in r["checks"]))

    def test_status_thresholds(self):
        expected = {5: (100, "EXCELENTE"), 4: (80, "EXCELENTE"), 3: (60, "ACEPTABLE"),
                    2: (40, "RIESGO"), 1: (20, "CRITICO"), 0: (0, "CRITICO")}
        for passing, (score, status) in expected.items():
            with self.subTest(passing=passing), mock.patch.object(cm, "CHECKS", fake_checks(passing, 5)):
                r = cm.compute()
                self.assertEqual((r["score"], r["status"]), (score, status))

    def test_weighted_score(self):
        checks = [("A-1", "a", "Govern", 8, lambda: (True, "")), ("A-2", "b", "Govern", 2, lambda: (False, ""))]
        with mock.patch.object(cm, "CHECKS", checks):
            self.assertEqual(cm.compute()["score"], 80)

    def test_exception_in_a_check_counts_as_failed(self):
        def boom():
            raise RuntimeError("fallo")
        with mock.patch.object(cm, "CHECKS", [("A-1", "a", "Govern", 1, boom)]):
            c = cm.compute()["checks"][0]
        self.assertFalse(c["passed"])
        self.assertTrue(c["detail"].startswith("error"))

    def test_no_checks_does_not_divide_by_zero(self):
        with mock.patch.object(cm, "CHECKS", []):
            self.assertEqual(cm.compute()["score"], 0)

    def test_category_breakdown_adds_up(self):
        r = cm.compute(demo=True)
        self.assertEqual(set(r["categories"]), FUNCTIONS)
        self.assertEqual(sum(v["total"] for v in r["categories"].values()), r["total"])
        self.assertEqual(sum(v["count"] for v in r["categories"].values()), 21)
        self.assertTrue(all(v["score"] == 100 for v in r["categories"].values()))

    def test_result_schema(self):
        r = cm.compute(demo=True)
        for key in ("score", "status", "earned", "total", "timestamp", "platform", "categories", "checks"):
            self.assertIn(key, r)
        for key in ("id", "name", "category", "weight", "passed", "detail"):
            self.assertIn(key, r["checks"][0])


class TestCli(unittest.TestCase):
    def test_json_output_in_demo_mode(self):
        out = subprocess.run([sys.executable, os.path.join(ROOT, "cybersecurity_metric.py"), "--demo", "--json"],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertEqual(json.loads(out.stdout)["score"], 100)


if __name__ == "__main__":
    unittest.main()
