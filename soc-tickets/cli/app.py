from textual.app import App
from textual.binding import Binding
from .screens.dashboard import DashboardScreen


class SOCApp(App):
    """Security Operations Center - Terminal Interface."""

    CSS = """
    Screen {
        background: #0f172a;
    }

    Header {
        background: #1e293b;
        color: #ef4444;
        text-style: bold;
    }

    Footer {
        background: #1e293b;
        color: #94a3b8;
    }

    StatsPanel {
        height: 5;
        margin: 1 1 0 1;
    }

    TicketTable {
        margin: 0 1;
        height: 1fr;
        border: solid #334155;
    }

    DataTable {
        background: #0f172a;
    }

    DataTable > .datatable--header {
        background: #1e293b;
        color: #94a3b8;
    }

    DataTable > .datatable--cursor {
        background: #1e40af;
    }

    #form {
        margin: 1 2;
        padding: 1;
        border: solid #334155;
    }

    Input {
        background: #1e293b;
        border: solid #334155;
        color: #e2e8f0;
        margin-bottom: 1;
    }

    TextArea {
        background: #1e293b;
        border: solid #334155;
        color: #e2e8f0;
        height: 8;
        margin-bottom: 1;
    }

    Select {
        background: #1e293b;
        border: solid #334155;
        color: #e2e8f0;
        margin-bottom: 1;
    }

    Button.-primary {
        background: #dc2626;
        border: none;
    }

    Button.-success {
        background: #16a34a;
    }

    Button.-error {
        background: #dc2626;
    }

    Button.-warning {
        background: #d97706;
    }

    #chat-section {
        height: 1fr;
        margin: 1;
    }

    #chat-left {
        width: 1fr;
        border: solid #334155;
        padding: 1;
    }

    #chat-log {
        height: 1fr;
        margin-bottom: 1;
    }

    #ticket-info {
        height: auto;
        margin: 1;
    }

    #actions {
        height: 3;
        margin: 0 1;
    }

    #status-msg {
        margin: 1;
    }

    #flags-display {
        margin: 1;
        height: 1fr;
    }
    """

    BINDINGS = [
        Binding("ctrl+c", "quit", "Quit", show=True),
    ]

    def on_mount(self) -> None:
        self.push_screen(DashboardScreen())

    def action_quit(self) -> None:
        self.exit()


def run():
    """Entry point for the CLI."""
    app = SOCApp()
    app.run()


if __name__ == "__main__":
    run()
