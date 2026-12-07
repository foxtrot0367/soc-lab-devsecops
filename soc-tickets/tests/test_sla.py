from datetime import datetime, timedelta, timezone

import pytest

from backend import jobs
from backend.models import TicketCreate, TicketStatus, TicketUpdate

pytestmark = pytest.mark.usefixtures("seed_staff")  # ids fijos de agentes: ver conftest.py

S = TicketStatus


async def test_pending_pauses_sla_and_resume_extends_deadline(svc, clock, ticket):
    original_deadline = ticket.sla_deadline
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.IN_PROGRESS))

    clock.advance(hours=1)
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.PENDING))
    assert ticket.sla_paused_at == clock.now

    clock.advance(hours=3)
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.IN_PROGRESS))

    assert ticket.sla_paused_at is None
    assert ticket.sla_paused_total_s == 3 * 3600
    assert ticket.sla_deadline == original_deadline + timedelta(hours=3)


async def test_multiple_pauses_accumulate(svc, clock, ticket):
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.PENDING))
    clock.advance(hours=1)
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.IN_PROGRESS))
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.PENDING))
    clock.advance(minutes=30)
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.IN_PROGRESS))
    assert ticket.sla_paused_total_s == 5400


async def test_sla_job_skips_pending_tickets(session, session_factory, svc, monkeypatch):
    pending = await svc.create_ticket(TicketCreate(title="espera", description="d"))
    open_ = await svc.create_ticket(TicketCreate(title="abierto", description="d"))
    overdue = datetime(2000, 1, 1, tzinfo=timezone.utc)
    pending.status = S.PENDING
    for t in (pending, open_):
        t.sla_deadline = overdue
        session.add(t)
    await session.commit()

    monkeypatch.setattr(jobs, "AsyncSessionLocal", session_factory)
    result = await jobs.check_sla_breaches()

    await session.refresh(pending)
    await session.refresh(open_)
    assert result["escalated"] == [open_.ticket_id]
    assert pending.status == S.PENDING
    assert open_.status == S.ESCALATED
