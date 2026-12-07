import httpx
from textual.app import ComposeResult
from textual.screen import Screen
from textual.widgets import Static, Label, Button, Footer, Header, Switch, DataTable
from textual.containers import Horizontal, Vertical, ScrollableContainer
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

API_BASE = "http://localhost:8001/api"


class FeatureFlagsScreen(Screen):
    BINDINGS = [
        ("escape", "go_back", "Back"),
        ("r", "refresh", "Refresh"),
    ]

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.flags: dict = {}

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Vertical():
            yield Label("[bold cyan]Feature Flags[/bold cyan] — Toggle system capabilities", markup=True)
            yield Static(id="flags-display", markup=True)
            yield Button("Refresh", id="refresh-btn", variant="default")
            yield Button("Back", id="back-btn", variant="default")
        yield Footer()

    def on_mount(self) -> None:
        self.call_later(self._load_flags)

    async def _load_flags(self) -> None:
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.get(f"{API_BASE}/metrics/flags", timeout=5)
                if resp.status_code == 200:
                    self.flags = resp.json()
                    self._render_flags()
        except Exception as e:
            display = self.query_one("#flags-display", Static)
            display.update(f"[red]Cannot reach API: {e}[/red]")

    def _render_flags(self) -> None:
        display = self.query_one("#flags-display", Static)
        lines = []
        for name, config in self.flags.items():
            enabled = config.get("enabled", False)
            rollout = config.get("rollout_percentage", 0)
            status = "[bold green]● ENABLED[/bold green]" if enabled else "[bold red]○ DISABLED[/bold red]"
            desc = config.get("description", "")
            lines.append(
                f"  {status}  [bold]{name.replace('_', ' ').title()}[/bold]  "
                f"[dim]{rollout}% rollout[/dim]\n"
                f"         [grey50]{desc}[/grey50]"
            )
        display.update(Panel("\n\n".join(lines), title="[bold]Feature Flags[/bold]", border_style="cyan"))

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "back-btn":
            self.app.pop_screen()
        elif event.button.id == "refresh-btn":
            await self._load_flags()

    def action_go_back(self) -> None:
        self.app.pop_screen()

    async def action_refresh(self) -> None:
        await self._load_flags()
