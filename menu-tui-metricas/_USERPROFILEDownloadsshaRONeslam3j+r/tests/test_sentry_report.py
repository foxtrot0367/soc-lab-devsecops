import importlib.util
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

PATH = "/opt/sentry-resend-alerts/sentry_report.py"


def load_module():
    spec = importlib.util.spec_from_file_location("sentry_report", PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@unittest.skipUnless(os.path.exists(PATH), "sentry_report.py no esta en este equipo")
class TestSentryReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sr = load_module()
        cls.fail_re = re.compile(cls.sr.DEFAULT_FAIL)
        cls.warn_re = re.compile(cls.sr.DEFAULT_WARN)

    def evaluate(self, text, rc=0):
        return self.sr.evaluate(text, rc, self.fail_re, self.warn_re)

    def test_clean_output_is_info(self):
        self.assertEqual(self.evaluate("todo bien\nlisto")[0], "info")

    def test_nonzero_exit_code_is_error(self):
        self.assertEqual(self.evaluate("ok", rc=2)[0], "error")

    def test_fail_marker_is_error_even_with_exit_zero(self):
        level, fails, _ = self.evaluate("[FAIL] WAF sin respuesta")
        self.assertEqual(level, "error")
        self.assertEqual(fails, ["[FAIL] WAF sin respuesta"])

    def test_traceback_and_permission_denied_are_error(self):
        self.assertEqual(self.evaluate("Traceback (most recent call last)")[0], "error")
        self.assertEqual(self.evaluate("bash: x: Permission denied")[0], "error")

    def test_warn_marker_is_warning(self):
        self.assertEqual(self.evaluate("[WARN] fail2ban inactivo")[0], "warning")

    def test_error_wins_over_warning(self):
        self.assertEqual(self.evaluate("[WARN] a\n[ERROR] b")[0], "error")

    def test_ansi_colors_are_stripped(self):
        self.assertEqual(self.sr.ANSI.sub("", "\x1b[0;31mrojo\x1b[0m"), "rojo")

    def test_envelope_groups_by_script_and_level(self):
        event, body = self.sr.build_envelope("autodiagnostico", "error", "FALLO", 1, 2.0, ["x.sh"],
                                             ["[FAIL] a"], "log", "production", "host", "[FAIL] a")
        self.assertEqual(event["fingerprint"], ["log-report", "autodiagnostico", "error"])
        self.assertEqual(event["tags"]["script"], "autodiagnostico")
        self.assertIn(b'"type": "attachment"', body)

    def test_load_dsn_prefers_cli_then_environment(self):
        self.assertEqual(self.sr.load_dsn("https://k@host/1"), "https://k@host/1")
        with mock.patch.dict(os.environ, {"SENTRY_DSN": "https://env@host/2"}):
            self.assertEqual(self.sr.load_dsn(None), "https://env@host/2")


@unittest.skipUnless(os.path.exists(PATH), "sentry_report.py no esta en este equipo")
class TestLocalMirror(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sr = load_module()

    def test_mirror_appends_one_json_line_per_alert(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.jsonl")
            with mock.patch.object(self.sr, "SIEM_JSONL", p):
                self.sr.mirror_local("autodiagnostico", "error", "[FAIL] WAF")
                self.sr.mirror_local("readiness", "warning", "[WARN] x")
            with open(p, encoding="utf-8") as fh:
                rows = [json.loads(line) for line in fh]
        self.assertEqual([r["name"] for r in rows], ["autodiagnostico", "readiness"])
        self.assertEqual(set(rows[0]), {"ts", "level", "name", "title"})

    def test_mirror_never_raises_when_path_is_unwritable(self):
        with mock.patch.object(self.sr, "SIEM_JSONL", "/no/existe/dir/s.jsonl"):
            self.sr.mirror_local("x", "error", "t")

    def test_mirror_output_is_readable_by_the_siem_tab(self):
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        import siem_alerts as s
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "s.jsonl")
            with mock.patch.object(self.sr, "SIEM_JSONL", p), mock.patch.object(s, "JSONL", p), \
                    mock.patch.object(s, "CADDY", "/nonexistent"), mock.patch.object(s, "F2B", "/nonexistent"):
                self.sr.mirror_local("autodiagnostico", "error", "[FAIL] WAF")
                alerts = s.load_alerts()
        self.assertEqual([(a["sev"], a["source"]) for a in alerts], [("ALTA", "autodiagnostico")])


if __name__ == "__main__":
    unittest.main()
