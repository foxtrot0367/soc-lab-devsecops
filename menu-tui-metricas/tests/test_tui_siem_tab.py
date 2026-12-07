import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import ciberseguridad_tui as tui
    from textual.widgets import Button, RichLog, Static, TabbedContent, TabPane
except ImportError as exc:  # pragma: no cover
    raise unittest.SkipTest(f"textual no disponible: {exc}")

import siem_alerts as s  # noqa: E402

CADDY = ("2026-11-05 12:10:00 [CRITICO] Payload malicioso desde 1.2.3.4\n"
         "2026-11-05 12:12:00 [INFO] Inicio de monitoreo\n")


class TestSiemTab(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        saved = (s.JSONL, s.CADDY, s.F2B)
        self.addCleanup(lambda: (setattr(s, "JSONL", saved[0]), setattr(s, "CADDY", saved[1]),
                                 setattr(s, "F2B", saved[2])))
        s.JSONL = os.path.join(tmp.name, "none.jsonl")
        s.F2B = os.path.join(tmp.name, "none.log")
        s.CADDY = os.path.join(tmp.name, "caddy.log")
        with open(s.CADDY, "w", encoding="utf-8") as fh:
            fh.write(CADDY)

    async def open_tab(self, pilot, app):
        pane = next(p for p in app.query(TabPane) if "SIEM" in str(p._title))
        app.query_one(TabbedContent).active = pane.id
        await pilot.pause(0.6)

    async def test_tab_exists_and_shows_summary(self):
        app = tui.CybersecurityTUI()
        async with app.run_test(size=(120, 40)) as pilot:
            await self.open_tab(pilot, app)
            summary = str(app.query_one("#siem-summary", Static).render())
            self.assertIn("total 2", summary)
            self.assertIn("CRITICA: 1", summary)

    async def test_log_lists_alerts_by_severity(self):
        app = tui.CybersecurityTUI()
        async with app.run_test(size=(120, 40)) as pilot:
            await self.open_tab(pilot, app)
            self.assertEqual(len(app.query_one("#siem_log", RichLog).lines), 6)

    async def test_filter_button_toggles_high_severity_only(self):
        app = tui.CybersecurityTUI()
        async with app.run_test(size=(120, 40)) as pilot:
            await self.open_tab(pilot, app)
            log = app.query_one("#siem_log", RichLog)
            await pilot.click("#btn_siem_filter")
            await pilot.pause(0.4)
            self.assertEqual(len(log.lines), 3)
            self.assertEqual(str(app.query_one("#btn_siem_filter", Button).label), "Ver todas")
            await pilot.click("#btn_siem_filter")
            await pilot.pause(0.4)
            self.assertEqual(len(log.lines), 6)

    async def test_refresh_button_picks_up_new_alerts(self):
        app = tui.CybersecurityTUI()
        async with app.run_test(size=(120, 40)) as pilot:
            await self.open_tab(pilot, app)
            with open(s.CADDY, "a", encoding="utf-8") as fh:
                fh.write("2026-11-05 12:30:00 [CRITICO] Nuevo ataque desde 8.8.8.8\n")
            await pilot.click("#btn_siem_refresh")
            await pilot.pause(0.4)
            self.assertIn("total 3", str(app.query_one("#siem-summary", Static).render()))

    async def test_empty_sources_show_no_alerts_message(self):
        os.remove(s.CADDY)
        app = tui.CybersecurityTUI()
        async with app.run_test(size=(120, 40)) as pilot:
            await self.open_tab(pilot, app)
            self.assertIn("Sin alertas", str(app.query_one("#siem-summary", Static).render()))


if __name__ == "__main__":
    unittest.main()
