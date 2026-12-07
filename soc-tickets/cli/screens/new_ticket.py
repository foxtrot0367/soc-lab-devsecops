import httpx
from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import (
    Static, Label, Button, Footer, Header, Input, Select, TextArea
)
from textual.containers import Horizontal, Vertical

API_BASE = "http://localhost:8001/api"

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
CATEGORIES = [
    "SECURITY_BREACH", "MALWARE", "PHISHING", "UNAUTHORIZED_ACCESS",
    "DATA_EXFILTRATION", "DDOS", "VULNERABILITY", "INSIDER_THREAT",
    "COMPLIANCE", "NETWORK_ANOMALY", "ENDPOINT", "OTHER",
]


class NewTicketScreen(Screen):
    BINDINGS = [
        ("escape", "go_back", "Cancel"),
        ("ctrl+s", "submit", "Submit"),
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Vertical(id="form"):
            yield Label("[bold]Create Security Ticket[/bold]\nAI will auto-classify severity & suggest response actions.", markup=True)
            yield Label("Title *")
            yield Input(placeholder="e.g., Suspicious login from unknown IP", id="title")
            yield Label("Description *")
            yield TextArea(id="description")
            with Horizontal():
                with Vertical():
                    yield Label("Severity")
                    yield Select(
                        ((s, s) for s in SEVERITIES),
                        value="MEDIUM", id="severity",
                    )
                with Vertical():
                    yield Label("Category")
                    yield Select(
                        ((c.replace("_", " "), c) for c in CATEGORIES),
                        value="OTHER", id="category",
                    )
            with Horizontal():
                with Vertical():
                    yield Label("Source IP")
                    yield Input(placeholder="192.168.1.100", id="source_ip")
                with Vertical():
                    yield Label("Affected Assets")
                    yield Input(placeholder="web-server-01, db-server-02", id="affected_assets")
            with Horizontal():
                yield Button("Submit Ticket", id="submit-btn", variant="primary")
                yield Button("Cancel", id="cancel-btn")
        yield Static(id="status-msg")
        yield Footer()

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "submit-btn":
            await self._submit()
        elif event.button.id == "cancel-btn":
            self.app.pop_screen()

    async def action_submit(self) -> None:
        await self._submit()

    def action_go_back(self) -> None:
        self.app.pop_screen()

    async def _submit(self) -> None:
        title = self.query_one("#title", Input).value.strip()
        description = self.query_one("#description", TextArea).text.strip()
        severity = self.query_one("#severity", Select).value
        category = self.query_one("#category", Select).value
        source_ip = self.query_one("#source_ip", Input).value.strip() or None
        affected_assets = self.query_one("#affected_assets", Input).value.strip() or None
        status_msg = self.query_one("#status-msg", Static)

        if not title or not description:
            status_msg.update("[red]Title and Description are required.[/red]")
            return

        status_msg.update("[yellow]Submitting ticket and running AI classification...[/yellow]")
        self.query_one("#submit-btn", Button).disabled = True

        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.post(
                    f"{API_BASE}/tickets/",
                    json={
                        "title": title,
                        "description": description,
                        "severity": severity,
                        "category": category,
                        "source_ip": source_ip,
                        "affected_assets": affected_assets,
                    },
                )
                if resp.status_code == 201:
                    ticket = resp.json()
                    self.notify(
                        f"Ticket {ticket['ticket_id']} created! AI classified as {ticket.get('severity')}",
                        severity="information", timeout=5,
                    )
                    self.app.pop_screen()
                else:
                    status_msg.update(f"[red]Error: {resp.text}[/red]")
        except Exception as e:
            status_msg.update(f"[red]Connection error: {e}[/red]")
        finally:
            self.query_one("#submit-btn", Button).disabled = False
