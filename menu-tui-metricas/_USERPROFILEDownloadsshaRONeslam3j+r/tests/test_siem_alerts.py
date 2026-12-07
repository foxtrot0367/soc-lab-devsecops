import json
import os
import sys
import tempfile
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import siem_alerts as s  # noqa: E402

CADDY_CRIT = "2026-11-05 12:10:00 [CRITICO] Payload malicioso detectado desde 1.2.3.4"
CADDY_ALTA = "2026-11-05 12:11:00 [ALTA] Acceso denegado (WAF) desde 1.2.3.4"
CADDY_INFO = "2026-11-05 12:12:00 [INFO] Iniciando monitoreo desde 9.9.9.9"
F2B_BAN = "2026-11-05 12:20:00,123 fail2ban.actions        [99]: NOTICE  [sshd] Ban 5.6.7.8"
F2B_UNBAN = "2026-11-05 12:25:00,456 fail2ban.actions        [99]: NOTICE  [sshd] Unban 5.6.7.8"


def jline(level, name="script", title="t", ts="2026-11-05T12:00:00+00:00"):
    return json.dumps({"ts": ts, "level": level, "name": name, "title": title})


class SiemBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        saved = (s.JSONL, s.CADDY, s.F2B, s.TAIL_BYTES)
        self.addCleanup(lambda: (setattr(s, "JSONL", saved[0]), setattr(s, "CADDY", saved[1]),
                                 setattr(s, "F2B", saved[2]), setattr(s, "TAIL_BYTES", saved[3])))
        s.JSONL = os.path.join(self.dir, "siem.jsonl")
        s.CADDY = os.path.join(self.dir, "caddy.log")
        s.F2B = os.path.join(self.dir, "f2b.log")

    def write(self, path, *lines):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")


class TestSources(SiemBase):
    def test_missing_files_give_no_alerts(self):
        self.assertEqual(s.load_alerts(), [])
        self.assertIn("Sin alertas", s.render_summary([]))

    def test_jsonl_levels_map_to_severity(self):
        self.write(s.JSONL, jline("error"), jline("warning"), jline("info"), jline("desconocido"))
        sevs = sorted(a["sev"] for a in s.load_alerts())
        self.assertEqual(sevs, ["ALTA", "INFO", "INFO", "MEDIA"])

    def test_jsonl_fields_are_preserved(self):
        self.write(s.JSONL, jline("error", name="autodiagnostico", title="[FAIL] WAF"))
        a = s.load_alerts()[0]
        self.assertEqual((a["source"], a["msg"]), ("autodiagnostico", "[FAIL] WAF"))
        self.assertEqual(a["ts"], datetime(2026, 11, 5, 12, 0, 0))

    def test_malformed_json_lines_are_skipped(self):
        self.write(s.JSONL, "no es json", jline("error"), "{roto")
        self.assertEqual(len(s.load_alerts()), 1)

    def test_caddy_levels_and_unparsable_lines(self):
        self.write(s.CADDY, CADDY_CRIT, CADDY_ALTA, CADDY_INFO, "linea sin formato")
        by = {a["sev"] for a in s.load_alerts()}
        self.assertEqual(by, {"CRITICA", "ALTA", "INFO"})
        self.assertEqual(len(s.load_alerts()), 3)

    def test_fail2ban_ban_is_high_unban_is_info(self):
        self.write(s.F2B, F2B_BAN, F2B_UNBAN, "2026-11-05 12:30:00,1 fail2ban.server [1]: INFO  Jail started")
        got = {a["msg"]: a["sev"] for a in s.load_alerts()}
        self.assertEqual(got["[sshd] Ban 5.6.7.8"], "ALTA")
        self.assertEqual(got["[sshd] Unban 5.6.7.8"], "INFO")
        self.assertEqual(len(got), 2)

    def test_timestamp_parsing(self):
        self.assertEqual(s._parse_ts("2026-11-05T12:00:00Z"), datetime(2026, 11, 5, 12))
        self.assertEqual(s._parse_ts("2026-11-05T12:00:00+00:00"), datetime(2026, 11, 5, 12))
        self.assertEqual(s._parse_ts("basura"), datetime.min)

    def test_only_tail_of_big_files_is_read(self):
        s.TAIL_BYTES = 300
        self.write(s.CADDY, *[f"2026-11-05 12:{i:02d}:00 [ALTA] evento {i} desde 1.1.1.1" for i in range(60)])
        alerts = s.load_alerts()
        self.assertLess(len(alerts), 60)
        self.assertIn("evento 59", alerts[0]["msg"])


class TestOrganization(SiemBase):
    def test_sorted_newest_first_across_sources(self):
        self.write(s.JSONL, jline("error", ts="2026-11-05T12:15:00+00:00"))
        self.write(s.CADDY, CADDY_CRIT)
        self.write(s.F2B, F2B_BAN)
        ts = [a["ts"] for a in s.load_alerts()]
        self.assertEqual(ts, sorted(ts, reverse=True))
        self.assertEqual(len(ts), 3)

    def test_invalid_timestamp_sorts_last(self):
        self.write(s.JSONL, jline("error", ts="basura"), jline("error"))
        alerts = s.load_alerts()
        self.assertEqual(alerts[-1]["ts"], datetime.min)

    def test_summary_counts_and_top_ips_only_from_high_severity(self):
        self.write(s.CADDY, CADDY_CRIT, CADDY_ALTA, CADDY_INFO)
        by_sev, by_src, ips = s.summarize(s.load_alerts())
        self.assertEqual((by_sev["CRITICA"], by_sev["ALTA"], by_sev["INFO"]), (1, 1, 1))
        self.assertEqual(by_src["caddy"], 3)
        self.assertEqual(ips["1.2.3.4"], 2)
        self.assertNotIn("9.9.9.9", ips)

    def test_rows_grouped_by_severity_in_order(self):
        self.write(s.CADDY, CADDY_INFO, CADDY_ALTA, CADDY_CRIT)
        text = "\n".join(s.render_rows(s.load_alerts()))
        self.assertLess(text.index("CRITICA"), text.index("ALTA"))
        self.assertLess(text.index("ALTA"), text.index("INFO"))

    def test_only_high_hides_medium_and_info(self):
        self.write(s.JSONL, jline("warning"), jline("info"), jline("error"))
        text = "\n".join(s.render_rows(s.load_alerts(), only_high=True))
        self.assertIn("ALTA", text)
        self.assertNotIn("MEDIA", text)
        self.assertNotIn("INFO", text)

    def test_limit_per_group(self):
        self.write(s.JSONL, *[jline("error", title=f"e{i}") for i in range(10)])
        rows = s.render_rows(s.load_alerts(), limit=3)
        self.assertEqual(len(rows), 1 + 3)

    def test_markup_in_messages_is_escaped(self):
        self.write(s.JSONL, jline("error", title="[red]inyeccion[/red]"))
        text = "\n".join(s.render_rows(s.load_alerts()))
        self.assertIn("\\[red]", text)


if __name__ == "__main__":
    unittest.main()
