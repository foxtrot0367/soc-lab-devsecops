import json

import pytest
from sqlmodel import select

from backend.models import (
    AuditAction, AuditLog, NotificationOutbox, Role, TicketCreate, TicketStatus, TicketUpdate,
)
from backend.models import UserRole
from backend.workflow import AlreadyAssigned, InvalidAssignee, InvalidTransition, PermissionDenied

pytestmark = pytest.mark.usefixtures("seed_staff")  # ids fijos de agentes: ver conftest.py

S = TicketStatus


async def _audit(session, action):
    return (await session.exec(select(AuditLog).where(AuditLog.action == action))).all()


async def test_claim_assigns_and_starts_work(svc, session, ticket):
    claimed = await svc.claim(ticket.ticket_id, user_id=7)
    assert claimed.assignee_id == 7
    assert claimed.status == S.IN_PROGRESS
    assert len(await _audit(session, AuditAction.CLAIM)) == 1


async def test_second_claim_loses(svc, ticket):
    await svc.claim(ticket.ticket_id, user_id=7)
    with pytest.raises(AlreadyAssigned):
        await svc.claim(ticket.ticket_id, user_id=8)
    assert ticket.assignee_id == 7


async def test_claim_requires_identified_user(svc, ticket):
    with pytest.raises(PermissionDenied):
        await svc.claim(ticket.ticket_id, user_id=None)


async def test_requester_cannot_claim_or_assign(svc, ticket):
    with pytest.raises(PermissionDenied):
        await svc.claim(ticket.ticket_id, user_id=1, role=Role.REQUESTER)
    with pytest.raises(PermissionDenied):
        await svc.assign(ticket.ticket_id, 2, by_user_id=1, role=Role.REQUESTER)


async def test_cannot_claim_closed_ticket(svc, session, ticket):
    ticket.status = S.CLOSED
    session.add(ticket)
    await session.flush()
    with pytest.raises(InvalidTransition):
        await svc.claim(ticket.ticket_id, user_id=7)


async def test_claim_unknown_ticket_returns_none(svc):
    assert await svc.claim("SOC-NOPE", user_id=7) is None


async def test_reassign_records_before_and_after(svc, session, ticket):
    await svc.assign(ticket.ticket_id, 3, by_user_id=1)
    await svc.assign(ticket.ticket_id, 4, by_user_id=1)
    logs = await _audit(session, AuditAction.ASSIGN)
    assert len(logs) == 2
    assert json.loads(logs[-1].before_state)["assignee_id"] == 3
    assert json.loads(logs[-1].after_state)["assignee_id"] == 4


async def test_assignment_enqueues_notification_for_assignee(svc, session, ticket):
    await svc.assign(ticket.ticket_id, 3, by_user_id=1)
    rows = (await session.exec(select(NotificationOutbox))).all()
    assert [(r.event, r.recipient_id, r.status) for r in rows] == [("ticket_assigned", 3, "pending")]


async def test_queue_filters(svc, ticket):
    other = await svc.create_ticket(TicketCreate(title="otro", description="d"))
    await svc.claim(ticket.ticket_id, user_id=7)
    await svc.update_ticket(other.ticket_id, TicketUpdate(status=S.CLOSED))

    unassigned = await svc.list_tickets(unassigned=True)
    assert [t.ticket_id for t in unassigned] == [other.ticket_id]

    active_unassigned = await svc.list_tickets(unassigned=True, active_only=True)
    assert active_unassigned == []

    mine = await svc.list_tickets(assignee_id=7, active_only=True)
    assert [t.ticket_id for t in mine] == [ticket.ticket_id]


async def test_assign_rejects_unknown_user(svc, ticket):
    with pytest.raises(InvalidAssignee):
        await svc.assign(ticket.ticket_id, 9999, by_user_id=1)


async def test_assign_rejects_requester_and_inactive_user(svc, ticket, make_user):
    requester = await make_user("solicitante")
    inactive = await make_user("baja", role=UserRole.AGENT, is_active=False)
    for user in (requester, inactive):
        with pytest.raises(InvalidAssignee):
            await svc.assign(ticket.ticket_id, user.id, by_user_id=1)
    assert ticket.assignee_id is None
