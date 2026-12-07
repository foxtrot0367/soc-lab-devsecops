"""Página de reportes para agentes y administradores."""
from fasthtml.common import H2, P, Div, Table, Tr, Th, Td, Span, A, Main
from starlette.exceptions import HTTPException

from backend.database import AsyncSessionLocal
from backend.reports import get_report
from .layout import is_agent, navbar, rt

WINDOWS = (7, 30, 90)


def _fmt_hours(value) -> str:
    if value is None:
        return "—"
    return f"{value * 60:.0f} min" if value < 1 else f"{value:.1f} h"


def _card(label: str, value: str, color: str = "var(--primary)"):
    return Div(Span(value, cls="stat-number", style=f"color:{color};"), P(label, cls="stat-label"), cls="stat-card")


@rt("/reports", methods=["GET"])
async def reports_page(req, days: int = 30):
    user = req.scope["user"]
    if not is_agent(user):
        raise HTTPException(403, "Los reportes son solo para agentes")
    days = days if days in WINDOWS else 30
    async with AsyncSessionLocal() as session:
        r = await get_report(session, days=days)

    compliance = r.sla_compliance
    ok = compliance is None or compliance >= 0.9
    rows = [Tr(Td(a.name), Td(str(a.active)), Td(str(a.resolved))) for a in r.by_agent]
    return (
        navbar(user),
        Main(
            Div(
                Div(
                    H2("Reportes", style="margin:0;"),
                    Div(*[A(f"{d} días", href=f"/reports?days={d}",
                            cls="btn btn-primary" if d == days else "btn btn-secondary") for d in WINDOWS],
                        style="display:flex;gap:.5rem;"),
                    style="display:flex;justify-content:space-between;align-items:center;margin-bottom:1rem;",
                ),
                Div(
                    _card("Tickets creados", str(r.created)),
                    _card("Resueltos", str(r.resolved), "#22c55e"),
                    _card("Tiempo medio de resolución", _fmt_hours(r.avg_resolution_hours), "#f5f5f5"),
                    _card("Primera respuesta (media)", _fmt_hours(r.avg_first_response_hours), "#f5f5f5"),
                    cls="stats-grid",
                ),
                Div(
                    _card("Cumplimiento de SLA", "—" if compliance is None else f"{compliance:.0%}",
                          "#22c55e" if ok else "#ef4444"),
                    _card("SLA incumplidos", str(r.sla_breached), "#ef4444" if r.sla_breached else "#a3a3a3"),
                    _card("Abiertos fuera de plazo", str(r.open_overdue), "#ef4444" if r.open_overdue else "#a3a3a3"),
                    _card("Sin asignar", str(r.unassigned), "#f97316" if r.unassigned else "#a3a3a3"),
                    cls="stats-grid",
                ),
                Div(
                    P("Carga por agente", cls="chart-title"),
                    Table(Tr(Th("Agente"), Th("Abiertos ahora"), Th(f"Resueltos ({days} días)")), *rows)
                    if rows else P("Aún no hay tickets asignados en este periodo.", cls="hint"),
                    cls="card",
                ),
                P("Cumple el SLA el ticket resuelto antes de su plazo (el plazo ya descuenta las pausas en "
                  "PENDING); cuenta como incumplido el abierto con el plazo vencido.", cls="hint"),
                cls="container",
            )
        ),
    )
