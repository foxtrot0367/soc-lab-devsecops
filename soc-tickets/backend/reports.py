"""Métricas de la mesa de ayuda: se calculan en Python sobre los tickets de una ventana, sin SQL específico."""
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable, Optional

from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from .models import Ticket, TicketStatus, User, UserRole, utcnow

OPEN_STATES = {TicketStatus.OPEN, TicketStatus.IN_PROGRESS, TicketStatus.ESCALATED, TicketStatus.PENDING}


@dataclass
class AgentLoad:
    agent_id: int
    name: str
    active: int = 0      # tickets que tiene abiertos ahora
    resolved: int = 0    # resueltos o cerrados en la ventana


@dataclass
class Report:
    days: int
    created: int = 0
    resolved: int = 0
    avg_resolution_hours: Optional[float] = None
    avg_first_response_hours: Optional[float] = None
    sla_met: int = 0
    sla_breached: int = 0
    open_overdue: int = 0
    unassigned: int = 0
    by_agent: list[AgentLoad] = field(default_factory=list)

    @property
    def sla_compliance(self) -> Optional[float]:
        """Fracción (0-1) de tickets con SLA evaluable que lo cumplieron; None si no hay ninguno."""
        judged = self.sla_met + self.sla_breached
        return self.sla_met / judged if judged else None


def _hours(delta: timedelta) -> float:
    return delta.total_seconds() / 3600


def build_report(tickets: Iterable[Ticket], names: dict[int, str], now: datetime, days: int) -> Report:
    """`tickets`: los creados en la ventana. Un ticket resuelto cumple el SLA si resolved_at <= sla_deadline
    (el plazo ya incluye las pausas por PENDING); uno abierto con el plazo vencido cuenta como incumplido."""
    report = Report(days=days)
    resolution, first_response = [], []
    agents: dict[int, AgentLoad] = {}

    def agent(aid: int) -> AgentLoad:
        return agents.setdefault(aid, AgentLoad(aid, names.get(aid, f"#{aid}")))

    for t in tickets:
        report.created += 1
        done = t.status in (TicketStatus.RESOLVED, TicketStatus.CLOSED) and t.resolved_at is not None
        if done:
            report.resolved += 1
            resolution.append(_hours(t.resolved_at - t.created_at))
            if t.sla_deadline:
                if t.resolved_at <= t.sla_deadline:
                    report.sla_met += 1
                else:
                    report.sla_breached += 1
            if t.assignee_id:
                agent(t.assignee_id).resolved += 1
        elif t.status in OPEN_STATES:
            if t.sla_deadline and t.status != TicketStatus.PENDING and t.sla_deadline < now:
                report.sla_breached += 1
                report.open_overdue += 1
            if t.assignee_id:
                agent(t.assignee_id).active += 1
            else:
                report.unassigned += 1
        if t.first_response_at:
            first_response.append(_hours(t.first_response_at - t.created_at))

    if resolution:
        report.avg_resolution_hours = sum(resolution) / len(resolution)
    if first_response:
        report.avg_first_response_hours = sum(first_response) / len(first_response)
    report.by_agent = sorted(agents.values(), key=lambda a: (-a.active, -a.resolved, a.name))
    return report


async def get_report(session: AsyncSession, days: int = 30, now: Optional[datetime] = None) -> Report:
    now = now or utcnow()
    since = now - timedelta(days=days)
    tickets = (await session.exec(select(Ticket).where(Ticket.created_at >= since))).all()
    staff = (await session.exec(
        select(User).where(User.role.in_([UserRole.AGENT, UserRole.ADMIN]))
    )).all()
    return build_report(tickets, {u.id: u.full_name for u in staff}, now, days)
