import itertools

import pytest
from sqlmodel import select

from backend.models import AuditAction, AuditLog, Role, Severity, TicketStatus, TicketUpdate
from backend.workflow import (
    ALLOWED_TRANSITIONS, InvalidTransition, PermissionDenied, validate_transition,
)

S = TicketStatus


class _FlagsOff:
    def is_enabled(self, flag, user_id=None):
        return False


@pytest.mark.parametrize("old,new", list(itertools.product(S, S)))
def test_agent_transition_matrix(old, new):
    if old == new or new in ALLOWED_TRANSITIONS[old]:
        validate_transition(old, new, Role.AGENT)
    else:
        with pytest.raises(InvalidTransition):
            validate_transition(old, new, Role.AGENT)


def test_closed_is_terminal():
    assert ALLOWED_TRANSITIONS[S.CLOSED] == set()


@pytest.mark.parametrize("old,new", [(S.RESOLVED, S.CLOSED), (S.RESOLVED, S.IN_PROGRESS)])
def test_requester_can_close_or_reopen_resolved(old, new):
    validate_transition(old, new, Role.REQUESTER)


@pytest.mark.parametrize("old,new", [
    (S.OPEN, S.CLOSED), (S.OPEN, S.IN_PROGRESS), (S.IN_PROGRESS, S.RESOLVED),
    (S.OPEN, S.ESCALATED), (S.FALSE_POSITIVE, S.CLOSED),
])
def test_requester_cannot_do_agent_transitions(old, new):
    with pytest.raises(PermissionDenied):
        validate_transition(old, new, Role.REQUESTER)


def test_none_role_is_treated_as_agent():
    validate_transition(S.IN_PROGRESS, S.RESOLVED, None)


async def _audit_actions(session):
    rows = (await session.exec(select(AuditLog.action))).all()
    return list(rows)


async def test_invalid_transition_leaves_ticket_untouched(svc, ticket):
    with pytest.raises(InvalidTransition):
        await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.RESOLVED))
    assert ticket.status == S.OPEN
    assert ticket.resolved_at is None


async def test_resolve_sets_resolved_at_and_logs_transition(svc, session, clock, ticket):
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.IN_PROGRESS))
    clock.advance(hours=2)
    resolved = await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.RESOLVED))
    assert resolved.resolved_at == clock.now
    assert (await _audit_actions(session)).count(AuditAction.TRANSITION) == 2


async def test_escalation_keeps_escalate_audit_action(svc, session, ticket):
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.ESCALATED))
    actions = await _audit_actions(session)
    assert AuditAction.ESCALATE in actions
    assert AuditAction.TRANSITION not in actions


async def test_reopen_clears_resolved_at(svc, ticket):
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.IN_PROGRESS))
    await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.RESOLVED))
    reopened = await svc.update_ticket(
        ticket.ticket_id, TicketUpdate(status=S.IN_PROGRESS), role=Role.REQUESTER,
    )
    assert reopened.status == S.IN_PROGRESS
    assert reopened.resolved_at is None


async def test_requester_cannot_edit_other_fields(svc, ticket):
    with pytest.raises(PermissionDenied):
        await svc.update_ticket(
            ticket.ticket_id, TicketUpdate(severity=Severity.LOW), role=Role.REQUESTER,
        )
    assert ticket.severity == Severity.MEDIUM


async def test_flag_off_keeps_legacy_free_transitions(svc, ticket):
    svc.flags = _FlagsOff()
    updated = await svc.update_ticket(ticket.ticket_id, TicketUpdate(status=S.RESOLVED))
    assert updated.status == S.RESOLVED
    assert updated.resolved_at is not None
