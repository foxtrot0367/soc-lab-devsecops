import pytest

from backend.models import CommentCreate, Role
from backend.workflow import PermissionDenied

pytestmark = pytest.mark.usefixtures("seed_staff")  # ids fijos de agentes: ver conftest.py


async def test_requester_never_sees_internal_comments(svc, ticket):
    await svc.add_comment(ticket.ticket_id, CommentCreate(content="público"), role=Role.AGENT)
    await svc.add_comment(
        ticket.ticket_id, CommentCreate(content="nota interna", is_internal=True), role=Role.AGENT,
    )

    as_requester = await svc.list_comments(ticket.ticket_id, role=Role.REQUESTER)
    as_agent = await svc.list_comments(ticket.ticket_id, role=Role.AGENT)

    assert [c.content for c in as_requester] == ["público"]
    assert [c.content for c in as_agent] == ["público", "nota interna"]


async def test_requester_cannot_create_internal_comment(svc, ticket):
    with pytest.raises(PermissionDenied):
        await svc.add_comment(
            ticket.ticket_id, CommentCreate(content="x", is_internal=True), role=Role.REQUESTER,
        )


async def test_list_comments_unknown_ticket_returns_none(svc):
    assert await svc.list_comments("SOC-NOPE") is None


async def test_first_response_set_by_first_public_agent_reply(svc, clock, ticket):
    clock.advance(minutes=20)
    await svc.add_comment(ticket.ticket_id, CommentCreate(content="hola"), user_id=1, role=Role.AGENT)
    first = ticket.first_response_at
    assert first == clock.now

    clock.advance(minutes=20)
    await svc.add_comment(ticket.ticket_id, CommentCreate(content="otra"), user_id=1, role=Role.AGENT)
    assert ticket.first_response_at == first


@pytest.mark.parametrize("data,role", [
    (CommentCreate(content="n", is_internal=True), Role.AGENT),
    (CommentCreate(content="r"), Role.REQUESTER),
    (CommentCreate(content="ia", is_ai_generated=True), Role.AGENT),
])
async def test_first_response_ignores_internal_requester_and_ai(svc, ticket, data, role):
    await svc.add_comment(ticket.ticket_id, data, role=role)
    assert ticket.first_response_at is None
