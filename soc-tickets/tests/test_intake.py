import hashlib
import hmac
import json

import pytest_asyncio
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlmodel import select

from api.routes import intake
from api.routes.webhooks import WEBHOOK_SECRET
from backend.database import AsyncSessionLocal, get_session
from backend.intake import clean_subject, find_ticket_ref, parse_inbound_email
from backend.models import Ticket, TicketComment, TicketSource

AUTH = {"X-Webhook-Secret": WEBHOOK_SECRET}


@pytest_asyncio.fixture
async def db():
    """Fábrica de sesiones sobre la base PostgreSQL de la suite (ver conftest.py)."""
    yield AsyncSessionLocal


@pytest_asyncio.fixture
async def client(db, monkeypatch):
    async def no_ai(*a, **kw):
        return None

    monkeypatch.setattr(intake, "_classify", no_ai)
    intake._form_hits.clear()
    monkeypatch.setattr(
        intake, "get_flags",
        lambda: type("F", (), {"is_enabled": lambda self, name, uid=None: True})(),
    )

    async def override():
        async with db() as session:
            yield session
            await session.commit()

    app = FastAPI()
    app.include_router(intake.router)
    app.dependency_overrides[get_session] = override
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://t") as c:
        yield c


async def _all(db, model):
    async with db() as s:
        return (await s.exec(select(model))).all()


# ─── helpers puros ────────────────────────────────────────────────────────────

def test_clean_subject_strips_reply_prefixes():
    assert clean_subject("Re: RE: Fwd: VPN caída") == "VPN caída"
    assert clean_subject("") == "(sin asunto)"
    assert len(clean_subject("x" * 500)) == 256


def test_find_ticket_ref():
    assert find_ticket_ref("Re: [SOC-AB12CD34] VPN") == "SOC-AB12CD34"
    assert find_ticket_ref("sin referencia") is None


def test_parse_inbound_email():
    mail = parse_inbound_email({
        "from": "Ana Pérez <ana@example.com>", "subject": "Re: Problema",
        "text": " hola ", "message_id": "<m1@x>",
    })
    assert mail["sender_email"] == "ana@example.com"
    assert mail["sender_name"] == "Ana Pérez"
    assert mail["title"] == "Problema"
    assert mail["body"] == "hola"


# ─── webhook ──────────────────────────────────────────────────────────────────

async def test_webhook_requires_auth(client):
    r = await client.post("/intake/webhook", json={"title": "a", "description": "b"})
    assert r.status_code == 401


async def test_webhook_creates_ticket_with_source(client, db):
    r = await client.post(
        "/intake/webhook", headers=AUTH,
        json={"title": "Alerta SIEM", "description": "regla 42", "severity": "HIGH",
              "external_ref": "siem-1"},
    )
    assert r.status_code == 201 and r.json()["created"] is True
    [t] = await _all(db, Ticket)
    assert t.source == TicketSource.WEBHOOK
    assert t.severity == "HIGH"
    assert t.external_ref == "siem-1"


async def test_webhook_accepts_hmac_signature(client):
    body = json.dumps({"title": "a", "description": "b"}).encode()
    sig = "sha256=" + hmac.new(WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
    r = await client.post(
        "/intake/webhook", content=body, headers={"X-Webhook-Signature": sig}
    )
    assert r.status_code == 201


async def test_webhook_is_idempotent_on_external_ref(client, db):
    payload = {"title": "a", "description": "b", "external_ref": "dup"}
    first = await client.post("/intake/webhook", headers=AUTH, json=payload)
    second = await client.post("/intake/webhook", headers=AUTH, json=payload)
    assert first.json()["ticket_id"] == second.json()["ticket_id"]
    assert second.json()["created"] is False
    assert len(await _all(db, Ticket)) == 1


async def test_webhook_rejects_invalid_payload(client):
    r = await client.post("/intake/webhook", headers=AUTH, json={"title": ""})
    assert r.status_code == 422


# ─── formulario ───────────────────────────────────────────────────────────────

FORM = {"name": "Ana", "email": "ana@example.com", "title": "No entra el correo",
        "description": "Desde ayer"}


async def test_form_creates_ticket(client, db):
    r = await client.post("/intake/form", json=FORM)
    assert r.status_code == 201
    [t] = await _all(db, Ticket)
    assert t.source == TicketSource.FORM
    assert "ana@example.com" in t.description


async def test_form_rejects_bad_email(client):
    r = await client.post("/intake/form", json={**FORM, "email": "no-es-email"})
    assert r.status_code == 422


async def test_form_honeypot_creates_nothing(client, db):
    r = await client.post("/intake/form", json={**FORM, "website": "spam.com"})
    assert r.json()["created"] is False
    assert await _all(db, Ticket) == []


async def test_form_rate_limited_per_ip(client):
    for _ in range(intake.FORM_LIMIT):
        assert (await client.post("/intake/form", json=FORM)).status_code == 201
    assert (await client.post("/intake/form", json=FORM)).status_code == 429


async def test_form_rate_limit_ignores_spoofed_forwarded_for(client):
    for i in range(intake.FORM_LIMIT):
        r = await client.post("/intake/form", json=FORM, headers={"X-Forwarded-For": f"10.0.0.{i}"})
        assert r.status_code == 201
    r = await client.post("/intake/form", json=FORM, headers={"X-Forwarded-For": "10.9.9.9"})
    assert r.status_code == 429


async def test_forwarded_for_is_used_from_trusted_proxy(client, monkeypatch):
    settings = type("S", (), {"trusted_proxies": ["127.0.0.1"]})()
    monkeypatch.setattr(intake, "get_settings", lambda: settings)
    for i in range(intake.FORM_LIMIT):
        r = await client.post("/intake/form", json=FORM, headers={"X-Forwarded-For": f"10.0.0.{i}"})
        assert r.status_code == 201
    # cada IP reenviada tiene su propio contador
    assert (await client.post("/intake/form", json=FORM, headers={"X-Forwarded-For": "10.9.9.9"})).status_code == 201


# ─── email ────────────────────────────────────────────────────────────────────

MAIL = {"from": "Ana <ana@example.com>", "subject": "VPN caída",
        "text": "No conecta", "message_id": "<m1@x>"}


async def test_email_requires_auth(client):
    assert (await client.post("/intake/email", json=MAIL)).status_code == 401


async def test_email_creates_ticket_then_reply_becomes_comment(client, db):
    r1 = await client.post("/intake/email", headers=AUTH, json=MAIL)
    assert r1.json()["action"] == "created"
    ticket_id = r1.json()["ticket_id"]

    reply = {**MAIL, "subject": f"Re: [{ticket_id}] VPN caída",
             "text": "Sigue igual", "message_id": "<m2@x>"}
    r2 = await client.post("/intake/email", headers=AUTH, json=reply)
    assert r2.json() == {"ticket_id": ticket_id, "action": "commented"}
    assert len(await _all(db, Ticket)) == 1
    [c] = await _all(db, TicketComment)
    assert "Sigue igual" in c.content


async def test_email_reply_found_by_in_reply_to(client, db):
    r1 = await client.post("/intake/email", headers=AUTH, json=MAIL)
    reply = {**MAIL, "subject": "Re: VPN caída", "message_id": "<m3@x>",
             "in_reply_to": "<m1@x>"}
    r2 = await client.post("/intake/email", headers=AUTH, json=reply)
    assert r2.json()["action"] == "commented"
    assert r2.json()["ticket_id"] == r1.json()["ticket_id"]


async def test_email_duplicate_message_id_is_ignored(client, db):
    await client.post("/intake/email", headers=AUTH, json=MAIL)
    r = await client.post("/intake/email", headers=AUTH, json=MAIL)
    assert r.json()["action"] == "duplicate"
    assert len(await _all(db, Ticket)) == 1


async def test_email_missing_fields_is_422(client):
    r = await client.post("/intake/email", headers=AUTH, json={"subject": "x"})
    assert r.status_code == 422


async def test_requester_email_reply_does_not_count_as_first_response(client, db):
    r1 = await client.post("/intake/email", headers=AUTH, json=MAIL)
    ticket_id = r1.json()["ticket_id"]
    reply = {**MAIL, "subject": f"Re: [{ticket_id}] VPN caída", "message_id": "<m2@x>"}
    await client.post("/intake/email", headers=AUTH, json=reply)
    [t] = await _all(db, Ticket)
    assert t.first_response_at is None
