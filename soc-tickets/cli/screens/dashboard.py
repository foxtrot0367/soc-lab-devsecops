from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Static, DataTable, Label, Button, Footer, Header, RichLog
from textual.containers import Horizontal, Vertical, Container
from textual.reactive import reactive
from rich.text import Text
from rich.panel import Panel
from rich.table import Table
import httpx
import asyncio


API_BASE = "http://localhost:8001/api"

SEVERITY_COLORS = {
    "CRITICAL": "bold red",
    "HIGH": "bold orange1",
    "MEDIUM": "bold yellow",
    "LOW": "bold green",
    "INFO": "bold blue",
}

STATUS_COLORS = {
    "OPEN": "bright_blue",
    "IN_PROGRESS": "magenta",
    "ESCALATED": "red",
    "RESOLVED": "green",
    "CLOSED": "grey50",
    "FALSE_POSITIVE": "grey50",
    "PENDING": "yellow",
}


class StatsPanel(Static):
    total = reactive(0)
    open_count = reactive(0)
    critical = reactive(0)
    escalated = reactive(0)

    def render(self):
        return Panel(
            f"  [bold]Total[/bold]: [cyan]{self.total}[/cyan]   "
            f"[bold]Open[/bold]: [bright_blue]{self.open_count}[/bright_blue]   "
            f"[bold]Critical[/bold]: [red]{self.critical}[/red]   "
            f"[bold]Escalated[/bold]: [orange1]{self.escalated}[/orange1]",
            title="[bold red]SOC Statistics[/bold red]",
            border_style="red",
        )

    async def refresh_stats(self) -> None:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{API_BASE}/tickets/stats/summary", timeout=5)
                if resp.status_code == 200:
                    data = resp.json()
                    self.total = data.get("total", 0)
                    self.open_count = data.get("open", 0)
                    self.critical = data.get("critical", 0)
                    self.escalated = data.get("escalated", 0)
        except Exception:
            pass


class TicketTable(DataTable):
    BINDINGS = [
        ("enter", "select_row", "Open Ticket"),
        ("r", "refresh", "Refresh"),
    ]

    def on_mount(self) -> None:
        self.add_columns("Ticket ID", "Title", "Severity", "Status", "Category", "Source IP", "Created")
        self.cursor_type = "row"
        self.zebra_stripes = True
        self.app.call_later(self.load_tickets)

    async def load_tickets(self) -> None:
        self.clear()
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{API_BASE}/tickets/?limit=50", timeout=5)
                if resp.status_code == 200:
                    tickets = resp.json()
                    for t in tickets:
                        sev = t.get("severity", "")
                        sta = t.get("status", "")
                        self.add_row(
                            Text(t.get("ticket_id", ""), style="cyan"),
                            t.get("title", "")[:50],
                            Text(sev, style=SEVERITY_COLORS.get(sev, "")),
                            Text(sta, style=STATUS_COLORS.get(sta, "")),
                            t.get("category", "").replace("_", " "),
                            t.get("source_ip") or "-",
                            t.get("created_at", "")[:10],
                            key=t.get("ticket_id"),
                        )
        except Exception as e:
            self.app.notify(f"API Error: {e}", severity="error")

    async def action_refresh(self) -> None:
        await self.load_tickets()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        ticket_id = event.row_key.value
        if ticket_id:
            self.app.push_screen(TicketDetailScreen(ticket_id))


class DashboardScreen(Screen):
    BINDINGS = [
        ("n", "new_ticket", "New Ticket"),
        ("r", "refresh", "Refresh"),
        ("c", "chat", "AI Chat"),
        ("q", "quit", "Quit"),
        ("f", "flags", "Feature Flags"),
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield StatsPanel(id="stats")
        yield TicketTable(id="ticket-table")
        yield Footer()

    def on_mount(self) -> None:
        self.title = "🔴 SOC Ticket System"
        self.set_interval(30, self._auto_refresh)
        self.call_later(self._load_all)

    async def _load_all(self) -> None:
        stats = self.query_one("#stats", StatsPanel)
        await stats.refresh_stats()

    async def _auto_refresh(self) -> None:
        await self._load_all()
        table = self.query_one("#ticket-table", TicketTable)
        await table.load_tickets()
        self.notify("Auto-refreshed", timeout=2)

    def action_new_ticket(self) -> None:
        self.app.push_screen(NewTicketScreen())

    async def action_refresh(self) -> None:
        await self._load_all()
        table = self.query_one("#ticket-table", TicketTable)
        await table.load_tickets()
        self.notify("Refreshed", timeout=2)

    def action_flags(self) -> None:
        self.app.push_screen(FeatureFlagsScreen())

    def action_quit(self) -> None:
        self.app.exit()


# Import here to avoid circular
from .ticket_detail import TicketDetailScreen
from .new_ticket import NewTicketScreen
from .feature_flags import FeatureFlagsScreen
