import glob
import os
import re
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SCRIPTS = sorted(glob.glob(os.path.join(ROOT, "*.sh")))
EXPECTED = {
    "autodiagnostico.sh", "backup_system.sh", "caddy_alerts.sh", "check_readiness.sh",
    "deploy_caddy_waf.sh", "log_storage_management.sh", "red_inspection_audit.sh", "setup_fail2ban.sh",
}
NIST_LABELS = ("PROTEGER", "IDENTIFICAR", "DETECTAR", "RESPONDER", "RECUPERAR", "GOBERNAR")


class TestShellScripts(unittest.TestCase):
    def test_expected_scripts_exist(self):
        self.assertEqual({os.path.basename(p) for p in SCRIPTS}, EXPECTED)

    def test_scripts_are_executable_with_shebang(self):
        for path in SCRIPTS:
            with self.subTest(script=os.path.basename(path)):
                self.assertTrue(os.access(path, os.X_OK), "sin permiso de ejecucion")
                with open(path, encoding="utf-8") as fh:
                    self.assertRegex(fh.readline(), r"^#!.*\b(ba)?sh\b")

    def test_scripts_have_valid_bash_syntax(self):
        for path in SCRIPTS:
            with self.subTest(script=os.path.basename(path)):
                r = subprocess.run(["bash", "-n", path], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)


class TestTuiScriptMap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import ciberseguridad_tui as tui
        except ImportError as exc:
            raise unittest.SkipTest(f"textual no disponible: {exc}")
        cls.config = tui.SCRIPTS_CONFIG

    def test_every_configured_script_exists(self):
        for key, cfg in self.config.items():
            with self.subTest(card=key):
                self.assertTrue(os.path.isfile(os.path.join(ROOT, cfg["script"])), cfg["script"])

    def test_cards_have_required_fields_and_nist_function(self):
        for key, cfg in self.config.items():
            with self.subTest(card=key):
                for field in ("name", "script", "nist", "desc"):
                    self.assertTrue(cfg.get(field), field)
                self.assertTrue(any(lbl in cfg["nist"].upper() for lbl in NIST_LABELS), cfg["nist"])

    def test_no_script_is_mapped_twice(self):
        scripts = [c["script"] for c in self.config.values()]
        self.assertEqual(len(scripts), len(set(scripts)))


class TestKnownIssues(unittest.TestCase):
    @unittest.expectedFailure
    def test_caddy_alerts_reads_a_log_that_exists(self):
        """Falla hoy: CADDY_LOG apunta a /var/log/caddy/access.log, que no existe (el real esta en /opt/caddy/logs)."""
        with open(os.path.join(ROOT, "caddy_alerts.sh"), encoding="utf-8") as fh:
            path = re.search(r'^CADDY_LOG="([^"]+)"', fh.read(), re.M).group(1)
        self.assertTrue(os.path.exists(path), path)


if __name__ == "__main__":
    unittest.main()
