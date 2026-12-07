from fasthtml.common import (
    H2, H3, P, Div, Table, Tr, Th, Td, Span, A, Main,
)

from backend.database import AsyncSessionLocal
from datetime import timedelta

from backend.models import Ticket, UserRole, utcnow
from .charts import CHART_DAYS, STATUS_STACK, _daily_counts, daily_chart, severity_chart
from .layout import navbar, rt


# ─── Dashboard ────────────────────────────────────────────────────────────────

@rt("/", methods=["GET"])
async def dashboard(req):
    from sqlmodel import select, desc, func
    from backend.models import TicketStatus, Severity

    user = req.scope["user"]

    def scoped(stmt):
        # Un solicitante solo cuenta y ve sus propios tickets
        return stmt.where(Ticket.requester_id == user.id) if user.role == UserRole.REQUESTER else stmt

    async with AsyncSessionLocal() as session:
        total = (await session.exec(scoped(select(func.count(Ticket.id))))).one()
        open_c = (await session.exec(
            scoped(select(func.count(Ticket.id)).where(Ticket.status == TicketStatus.OPEN))
        )).one()
        crit = (await session.exec(
            scoped(select(func.count(Ticket.id)).where(Ticket.severity == Severity.CRITICAL))
        )).one()
        esc = (await session.exec(
            scoped(select(func.count(Ticket.id)).where(Ticket.status == TicketStatus.ESCALATED))
        )).one()
        stats = {"total": total, "open": open_c, "critical": crit, "escalated": esc}

        result = await session.exec(scoped(select(Ticket).order_by(desc(Ticket.created_at)).limit(10)))
        tickets = list(result.all())

        since = utcnow().replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(days=CHART_DAYS - 1)
        window = (await session.exec(scoped(
            select(Ticket.created_at, Ticket.status, Ticket.severity).where(Ticket.created_at >= since)
        ))).all()

    daily = _daily_counts([(created, status) for created, status, _ in window])
    sev_counts: dict = {}
    for _, _, sev in window:
        key = getattr(sev, "value", sev)
        sev_counts[key] = sev_counts.get(key, 0) + 1

    rows = []
    for t in tickets:
        sev, sta = t.severity, t.status
        rows.append(Tr(
            Td(A(t.ticket_id, href=f"/tickets/{t.ticket_id}", style="color:#f87171;font-family:monospace;")),
            Td(t.title[:55] + ("…" if len(t.title) > 55 else ""), style="max-width:320px;"),
            Td(Span(sev, cls=f"severity-{sev}")),
            Td(Span(sta.replace("_", " "), cls=f"status-badge status-{sta}")),
            Td(t.category.replace("_", " "), style="color:#a3a3a3;font-size:0.85rem;"),
            Td(t.created_at.strftime("%Y-%m-%d") if t.created_at else ""),
        ))

    return (
        navbar(user),
        Main(
            Div(
                H2("Sistema de tickets Aquicreamos", style="margin-bottom:0.25rem;"),
                P("Real-time security incident management dashboard", style="color:#a3a3a3;"),
                Div(
                    Div(Span(str(stats["total"]), cls="stat-number"), P("Total Tickets", cls="stat-label"), cls="stat-card"),
                    Div(Span(str(stats["open"]), cls="stat-number", style="color:#f87171;"), P("Open", cls="stat-label"), cls="stat-card"),
                    Div(Span(str(stats["critical"]), cls="stat-number", style="color:#ef4444;"), P("Critical", cls="stat-label"), cls="stat-card"),
                    Div(Span(str(stats["escalated"]), cls="stat-number", style="color:#f97316;"), P("Escalated", cls="stat-label"), cls="stat-card"),
                    cls="stats-grid",
                ),
                Div(
                    Div(
                        H3(f"Tickets por día (últimos {CHART_DAYS} días)", cls="chart-title"),
                        daily_chart(daily),
                        Div(*[x for _, label, color in STATUS_STACK
                              for x in (Span(cls="dot", style=f"background:{color};"), label)],
                            cls="legend"),
                        cls="card",
                    ),
                    Div(
                        H3(f"Por severidad (últimos {CHART_DAYS} días)", cls="chart-title"),
                        severity_chart(sev_counts),
                        cls="card",
                    ),
                    cls="charts-grid",
                ),
                Div(
                    H3("Recent Tickets", style="margin:0;"),
                    A("+ New Ticket", href="/tickets/new", cls="btn btn-primary"),
                    style="display:flex;justify-content:space-between;align-items:center;margin:1.5rem 0 0.75rem;",
                ),
                Table(
                    Tr(Th("Ticket ID"), Th("Title"), Th("Severity"), Th("Status"), Th("Category"), Th("Date")),
                    *rows,
                ),
                cls="container",
            )
        ),
    )


