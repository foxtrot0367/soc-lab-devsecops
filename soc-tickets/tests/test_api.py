"""Rutas de tickets con flujo de trabajo: cola, reclamo, asignación, estados y comentarios internos."""
from types import SimpleNamespace

import pytest_asyncio

from backend.models import UserRole


@pytest_asyncio.fixture
async def people(client, make_user, login):
    """Un agente, otro agente y un solicitante, con su token."""
    agent = await make_user("agent5", UserRole.AGENT)
    other = await make_user("agent6", UserRole.AGENT)
    requester = await make_user("req99", UserRole.REQUESTER)
    return SimpleNamespace(
        agent=agent, other=other, requester=requester,
        AGENT=await login(client, "agent5"),
        OTHER_AGENT=await login(client, "agent6"),
        REQUESTER=await login(client, "req99"),
    )


async def _new_ticket(client, headers, title="VPN caída"):
    r = await client.post("/tickets/", json={"title": title, "description": "d"}, headers=headers)
    assert r.status_code == 201, r.text
    return r.json()["ticket_id"]


async def test_queue_route_is_not_shadowed_by_ticket_id(client, people):
    await _new_ticket(client, people.REQUESTER)
    await _new_ticket(client, people.REQUESTER, "otro")
    r = await client.get("/tickets/queue", headers=people.AGENT)
    assert r.status_code == 200
    assert len(r.json()) == 2


async def test_claim_flow_and_queue_views(client, people):
    first = await _new_ticket(client, people.REQUESTER)
    await _new_ticket(client, people.REQUESTER, "otro")

    r = await client.post(f"/tickets/{first}/claim", headers=people.AGENT)
    assert r.status_code == 200
    assert (r.json()["assignee_id"], r.json()["status"]) == (people.agent.id, "IN_PROGRESS")

    lost = await client.post(f"/tickets/{first}/claim", headers=people.OTHER_AGENT)
    assert lost.status_code == 409

    unassigned = await client.get("/tickets/queue", headers=people.AGENT)
    assert len(unassigned.json()) == 1
    mine = await client.get("/tickets/queue?mine=true", headers=people.AGENT)
    assert [t["ticket_id"] for t in mine.json()] == [first]


async def test_requester_is_blocked_from_agent_endpoints(client, people):
    tid = await _new_ticket(client, people.REQUESTER)
    assert (await client.post(f"/tickets/{tid}/claim", headers=people.REQUESTER)).status_code == 403
    assert (await client.get("/tickets/queue", headers=people.REQUESTER)).status_code == 403
    r = await client.post(f"/tickets/{tid}/assign", json={"assignee_id": people.agent.id},
                          headers=people.REQUESTER)
    assert r.status_code == 403


async def test_identity_headers_no_longer_grant_anything(client, people):
    """Antes la identidad salía de X-User-Id / X-User-Role; ahora solo cuenta el token."""
    forged = {"X-User-Id": str(people.agent.id), "X-User-Role": "admin"}

    assert (await client.get("/tickets/queue", headers=forged)).status_code == 401
    # y un token de solicitante no se mejora con una cabecera de rol
    r = await client.get("/tickets/queue", headers={**people.REQUESTER, "X-User-Role": "admin"})
    assert r.status_code == 403


async def test_assign_and_unknown_ticket(client, people):
    tid = await _new_ticket(client, people.REQUESTER)
    ok = await client.post(f"/tickets/{tid}/assign", json={"assignee_id": people.other.id},
                           headers=people.AGENT)
    assert ok.status_code == 200 and ok.json()["assignee_id"] == people.other.id
    missing = await client.post("/tickets/SOC-NOPE/assign", json={"assignee_id": people.other.id},
                                headers=people.AGENT)
    assert missing.status_code == 404


async def test_patch_enforces_workflow(client, people):
    tid = await _new_ticket(client, people.REQUESTER)
    bad = await client.patch(f"/tickets/{tid}", json={"status": "RESOLVED"}, headers=people.AGENT)
    assert bad.status_code == 409

    denied = await client.patch(f"/tickets/{tid}", json={"severity": "LOW"}, headers=people.REQUESTER)
    assert denied.status_code == 403

    ok = await client.patch(f"/tickets/{tid}", json={"status": "IN_PROGRESS"}, headers=people.AGENT)
    assert ok.status_code == 200 and ok.json()["status"] == "IN_PROGRESS"


async def test_internal_comments_hidden_from_requester(client, people):
    tid = await _new_ticket(client, people.REQUESTER)
    await client.post(f"/tickets/{tid}/comments", json={"content": "público"}, headers=people.AGENT)
    await client.post(
        f"/tickets/{tid}/comments", json={"content": "interno", "is_internal": True}, headers=people.AGENT,
    )

    as_requester = await client.get(f"/tickets/{tid}/comments", headers=people.REQUESTER)
    as_agent = await client.get(f"/tickets/{tid}/comments", headers=people.AGENT)
    assert [c["content"] for c in as_requester.json()] == ["público"]
    assert len(as_agent.json()) == 2

    denied = await client.post(
        f"/tickets/{tid}/comments", json={"content": "x", "is_internal": True}, headers=people.REQUESTER,
    )
    assert denied.status_code == 403
