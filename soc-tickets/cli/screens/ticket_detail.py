import json
import httpx
from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Static, Label, Button, Footer, Header, Input, RichLog, Select
from textual.containers import Horizontal, Vertical, ScrollableContainer
from textual.reactive import reactive
from rich.panel import Panel
from rich.text import Text
from rich.columns import Columns
from rich.markdown import Markdown

API_BASE = "http://localhost:8001/api"

SEVERITY_COLORS = {
    "CRITICAL": "bold red", "HIGH": "bold orange1",
    "MEDIUM": "bold yellow", "LOW": "bold green", "INFO": "bold blue",
}


class TicketInfo(Static):
    def __init__(self, ticket: dict, **kwargs):
        super().__init__(**kwargs)
        self.ticket = ticket

    def render(self):
        t = self.ticket
        sev = t.get("severity", "")
        sta = t.get("status", "")
        actions = t.get("ai_suggested_actions", "[]")
        if isinstance(actions, str):
            try:
                actions = json.loads(actions)
            except Exception:
                actions = []

        info = (
            f"[bold]Ticket:[/bold] [cyan]{t.get('ticket_id')}[/cyan]   "
            f"[bold]Severity:[/bold] [{SEVERITY_COLORS.get(sev, '')}]{sev}[/]   "
            f"[bold]Status:[/bold] [magenta]{sta}[/magenta]\n\n"
            f"[bold]Title:[/bold] {t.get('title', '')}\n"
            f"[bold]Category:[/bold] {t.get('category', '').replace('_', ' ')}\n"
            f"[bold]Source IP:[/bold] {t.get('source_ip') or 'N/A'}   "
            f"[bold]Assets:[/bold] {t.get('affected_assets') or 'N/A'}\n"
            f"[bold]Created:[/bold] {t.get('created_at', '')[:19]}\n"
            f"[bold]SLA Deadline:[/bold] {t.get('sla_deadline', 'N/A')}\n\n"
            f"[bold]Description:[/bold]\n{t.get('description', '')}\n\n"
        )

        if t.get("ai_summary"):
            confidence = t.get("ai_confidence", 0)
            info += (
                f"[bold yellow]AI Analysis[/bold yellow] "
                f"(confidence: {confidence:.0%}):\n"
                f"{t.get('ai_summary', '')}\n\n"
            )
            if actions:
                info += "[bold yellow]Suggested Actions:[/bold yellow]\n"
                for i, action in enumerate(actions, 1):
                    info += f"  {i}. {action}\n"

        return Panel(info, title=f"[bold]Ticket Detail[/bold]", border_style="cyan")


class ChatLog(RichLog):
    pass


class TicketDetailScreen(Screen):
    BINDINGS = [
        ("escape", "go_back", "Back"),
        ("ctrl+e", "escalate", "Escalate"),
        ("ctrl+r", "resolve", "Resolve"),
    ]

    def __init__(self, ticket_id: str, **kwargs):
        super().__init__(**kwargs)
        self.ticket_id = ticket_id
        self.ticket_data: dict = {}
        self.chat_history: list[dict] = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Vertical():
            yield Static(id="ticket-info", markup=True)
            with Horizontal(id="chat-section"):
                with Vertical(id="chat-left"):
                    yield Label("[bold cyan]AI Chat[/bold cyan] — Ask about this incident")
                    yield ChatLog(id="chat-log", markup=True, max_lines=200)
                    with Horizontal():
                        yield Input(placeholder="Ask the AI analyst...", id="chat-input")
                        yield Button("Send", id="send-btn", variant="primary")
            with Horizontal(id="actions"):
                yield Button("Escalate", id="escalate-btn", variant="error")
                yield Button("Resolve", id="resolve-btn", variant="success")
                yield Button("In Progress", id="inprogress-btn", variant="warning")
                yield Button("Back", id="back-btn")
        yield Footer()

    def on_mount(self) -> None:
        self.call_later(self._load_ticket)

    async def _load_ticket(self) -> None:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{API_BASE}/tickets/{self.ticket_id}", timeout=5)
                if resp.status_code == 200:
                    self.ticket_data = resp.json()
                    info = self.query_one("#ticket-info", Static)
                    info.update(TicketInfo(self.ticket_data).render())
        except Exception as e:
            self.notify(f"Error loading ticket: {e}", severity="error")

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id

        if btn_id == "send-btn":
            await self._send_chat()
        elif btn_id == "back-btn":
            self.app.pop_screen()
        elif btn_id == "escalate-btn":
            await self._change_status("ESCALATED")
        elif btn_id == "resolve-btn":
            await self._change_status("RESOLVED")
        elif btn_id == "inprogress-btn":
            await self._change_status("IN_PROGRESS")

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "chat-input":
            await self._send_chat()

    async def _send_chat(self) -> None:
        chat_input = self.query_one("#chat-input", Input)
        chat_log = self.query_one("#chat-log", RichLog)
        message = chat_input.value.strip()
        if not message:
            return

        chat_log.write(f"[bold cyan]You:[/bold cyan] {message}")
        chat_input.value = ""
        self.chat_history.append({"role": "user", "content": message})

        chat_log.write("[yellow]AI is analyzing...[/yellow]")
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.post(
                    f"{API_BASE}/tickets/{self.ticket_id}/chat",
                    json={"message": message, "history": self.chat_history},
                )
                if resp.status_code == 200:
                    ai_response = resp.json().get("response", "")
                    self.chat_history.append({"role": "assistant", "content": ai_response})
                    chat_log.write(f"[bold green]SOC-AI:[/bold green] {ai_response}")
                else:
                    chat_log.write("[red]AI response error[/red]")
        except Exception as e:
            chat_log.write(f"[red]Connection error: {e}[/red]")

    async def _change_status(self, new_status: str) -> None:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.patch(
                    f"{API_BASE}/tickets/{self.ticket_id}",
                    json={"status": new_status},
                    timeout=5,
                )
                if resp.status_code == 200:
                    self.notify(f"Status updated to {new_status}", severity="information")
                    await self._load_ticket()
        except Exception as e:
            self.notify(f"Error: {e}", severity="error")

    def action_go_back(self) -> None:
        self.app.pop_screen()

    async def action_escalate(self) -> None:
        await self._change_status("ESCALATED")

    async def action_resolve(self) -> None:
        await self._change_status("RESOLVED")
