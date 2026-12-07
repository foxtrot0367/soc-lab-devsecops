"""SYSTEM_TOKEN: el usuario `sistema` crea tickets sin JWT, y solo eso."""
import pytest

from backend.config import get_settings
from backend.models import UserRole

TOKEN = "t" * 40
BEARER = {"Authorization": f"Bearer {TOKEN}"}
PAYLOAD = {"title": "Alerta del sistema", "description": "d"}


@pytest.fixture
def system_token(monkeypatch):
    monkeypatch.setattr(get_settings(), "system_token", TOKEN)


async def test_system_token_creates_ticket(client, make_user, system_token):
    await make_user("sistema", UserRole.AGENT)
    r = await client.post("/tickets/", json=PAYLOAD, headers=BEARER)
    assert r.status_code == 201, r.text


async def test_system_token_is_limited_to_ticket_creation(client, make_user, system_token):
    await make_user("sistema", UserRole.AGENT)
    for path in ("/tickets/", "/tickets/queue", "/users/"):
        r = await client.get(path, headers=BEARER)
        assert r.status_code == 401, path


async def test_wrong_token_is_rejected(client, make_user, system_token):
    await make_user("sistema", UserRole.AGENT)
    r = await client.post("/tickets/", json=PAYLOAD, headers={"Authorization": "Bearer " + "x" * 40})
    assert r.status_code == 401


async def test_disabled_without_token_or_when_short(client, make_user, monkeypatch):
    await make_user("sistema", UserRole.AGENT)
    monkeypatch.setattr(get_settings(), "system_token", "")
    assert (await client.post("/tickets/", json=PAYLOAD, headers={"Authorization": "Bearer "})).status_code == 401
    monkeypatch.setattr(get_settings(), "system_token", "corto")
    assert (await client.post("/tickets/", json=PAYLOAD, headers={"Authorization": "Bearer corto"})).status_code == 401


async def test_requires_existing_active_system_user(client, system_token):
    r = await client.post("/tickets/", json=PAYLOAD, headers=BEARER)
    assert r.status_code == 401


async def test_normal_jwt_still_works(client, make_user, login, system_token):
    await make_user("someone", UserRole.REQUESTER)
    headers = await login(client, "someone")
    assert (await client.post("/tickets/", json=PAYLOAD, headers=headers)).status_code == 201
