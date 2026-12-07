from datetime import timedelta

import pytest
from sqlmodel import select

from backend import notifications
from backend.models import CommentCreate, NotificationOutbox, Role, TicketStatus, TicketUpdate

pytestmark = pytest.mark.usefixtures("seed_staff")  # ids fijos de agentes: ver conftest.py

S = TicketStatus


class _FlagsOff:
    def is_enabled(self, flag, user_id=None):
        return False


async def _rows(session):
    return (await session.exec(select(NotificationOutbox).order_by(NotificationOutbox.id))).all()


async def test_resolve_enqueues_event(svc, session, ticket):
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.IN_PROGRESS))
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.RESOLVED))
    assert [r.event for r in await _rows(session)] == ["ticket_resolved"]


async def test_public_comment_enqueues_but_internal_does_not(svc, session, ticket):
    await svc.add_comment(ticket.ticket_id, CommentCreate(content="público"), role=Role.AGENT)
    await svc.add_comment(
        ticket.ticket_id, CommentCreate(content="interno", is_internal=True), role=Role.AGENT,
    )
    assert [r.event for r in await _rows(session)] == ["comment_public"]


async def test_flag_off_enqueues_nothing(svc, session, ticket):
    svc.flags = _FlagsOff()
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.RESOLVED))
    await svc.add_comment(ticket.ticket_id, CommentCreate(content="x"))
    assert await _rows(session) == []


async def test_deliver_pending_marks_sent(svc, session, clock, ticket):
    await notifications.enqueue(session, "ticket_assigned", ticket, recipient_id=1)
    seen = []

    async def sender(row):
        seen.append(row.event)

    result = await notifications.deliver_pending(session, sender=sender, now=clock.now)

    row = (await _rows(session))[0]
    assert result == {"sent": 1, "failed": 0}
    assert seen == ["ticket_assigned"]
    assert (row.status, row.sent_at) == ("sent", clock.now)


async def test_failing_sender_retries_then_gives_up(session, ticket):
    await notifications.enqueue(session, "ticket_assigned", ticket)

    async def boom(row):
        raise RuntimeError("webhook caído")

    for expected_status in ("pending", "pending", "failed"):
        await notifications.deliver_pending(session, sender=boom)
        assert (await _rows(session))[0].status == expected_status

    again = await notifications.deliver_pending(session, sender=boom)
    assert again == {"sent": 0, "failed": 0}
    assert (await _rows(session))[0].attempts == notifications.MAX_ATTEMPTS


async def test_sla_warning_only_inside_window_and_only_once(svc, session, clock):
    from backend.models import TicketCreate

    soon = await svc.create_ticket(TicketCreate(title="pronto", description="d"))
    later = await svc.create_ticket(TicketCreate(title="luego", description="d"))
    paused = await svc.create_ticket(TicketCreate(title="pausa", description="d"))
    soon.sla_deadline = clock.now + timedelta(minutes=10)
    later.sla_deadline = clock.now + timedelta(hours=2)
    paused.sla_deadline = clock.now + timedelta(minutes=10)
    paused.status = S.PENDING
    for t in (soon, later, paused):
        session.add(t)
    await session.flush()

    assert await notifications.enqueue_sla_warnings(session, now=clock.now) == 1
    assert await notifications.enqueue_sla_warnings(session, now=clock.now) == 0
    rows = await _rows(session)
    assert [(r.event, r.ticket_id) for r in rows] == [("sla_warning", soon.id)]
