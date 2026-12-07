"""Quién puede ver y hacer qué: API de tickets, límite de intentos, CORS y web."""
import pytest
from sqlmodel import select

from backend.database import AsyncSessionLocal
from backend.models import AuditAction, AuditLog, Ticket, TicketStatus, UserRole

PASSWORD = "correct-horse-battery"
NEW_TICKET = {"title": "No abre el VPN", "description": "Desde ayer falla", "severity": "CRITICAL", "category": "MALWARE"}


async def _fetch_ticket(ticket_id: str) -> Ticket:
    async with AsyncSessionLocal() as session:
        return (await session.exec(select(Ticket).where(Ticket.ticket_id == ticket_id))).one()


# ═══ API: sin token ═══════════════════════════════════════════════════════════════════════

@pytest.mark.parametrize("method, path", [
    ("GET", "/tickets/"),
    ("POST", "/tickets/"),
    ("GET", "/tickets/SOC-X"),
    ("PATCH", "/tickets/SOC-X"),
    ("POST", "/tickets/SOC-X/comments"),
    ("POST", "/tickets/SOC-X/chat"),
    ("GET", "/tickets/stats/summary"),
    ("GET", "/metrics/"),
    ("GET", "/metrics/flags"),
    ("PATCH", "/metrics/flags/ai_auto_classification"),
])
async def test_ticket_and_metrics_routes_require_a_token(client, method, path):
    resp = await client.request(method, path, json={})

    assert resp.status_code == 401


async def test_health_is_public_and_does_not_leak_feature_flags(client):
    resp = await client.get("/metrics/health")

    assert resp.status_code == 200
    assert resp.json()["status"] == "ok" and "feature_flags" not in resp.json()


# ═══ API: tickets por rol ═════════════════════════════════════════════════════════════════

async def test_requester_creates_ticket_as_requester_and_cannot_choose_priority(client, make_user, login):
    ana = await make_user("ana", UserRole.REQUESTER)
    headers = await login(client, "ana")

    resp = await client.post("/tickets/", headers=headers, json=NEW_TICKET)

    assert resp.status_code == 201
    body = resp.json()
    assert body["requester_id"] == ana.id
    assert body["severity"] == "MEDIUM" and body["category"] == "OTHER"  # pidió CRITICAL/MALWARE


async def test_agent_can_set_priority(client, make_user, login):
    await make_user("ag", UserRole.AGENT)
    headers = await login(client, "ag")

    body = (await client.post("/tickets/", headers=headers, json=NEW_TICKET)).json()

    assert body["severity"] == "CRITICAL" and body["category"] == "MALWARE"


async def test_requester_lists_only_own_tickets_and_agent_lists_all(client, make_user, make_ticket, login):
    ana = await make_user("ana", UserRole.REQUESTER)
    bob = await make_user("bob", UserRole.REQUESTER)
    await make_user("ag", UserRole.AGENT)
    await make_ticket(ana, "de Ana")
    await make_ticket(bob, "de Bob")

    ana_titles = [t["title"] for t in (await client.get("/tickets/", headers=await login(client, "ana"))).json()]
    agent_titles = [t["title"] for t in (await client.get("/tickets/", headers=await login(client, "ag"))).json()]

    assert ana_titles == ["de Ana"]
    assert sorted(agent_titles) == ["de Ana", "de Bob"]


async def test_requester_gets_404_for_someone_elses_ticket(client, make_user, make_ticket, login):
    ana = await make_user("ana", UserRole.REQUESTER)
    bob = await make_user("bob", UserRole.REQUESTER)
    await make_user("ag", UserRole.AGENT)
    bobs = await make_ticket(bob, "de Bob")
    anas = await make_ticket(ana, "de Ana")
    ana_h, agent_h = await login(client, "ana"), await login(client, "ag")

    assert (await client.get(f"/tickets/{bobs.ticket_id}", headers=ana_h)).status_code == 404
    assert (await client.get(f"/tickets/{anas.ticket_id}", headers=ana_h)).status_code == 200
    assert (await client.get(f"/tickets/{bobs.ticket_id}", headers=agent_h)).status_code == 200


async def test_only_agents_can_update_and_the_audit_log_records_who(client, make_user, make_ticket, login):
    ana = await make_user("ana", UserRole.REQUESTER)
    agent = await make_user("ag", UserRole.AGENT)
    ticket = await make_ticket(ana, status=TicketStatus.IN_PROGRESS)

    # La transición IN_PROGRESS -> RESOLVED es válida, pero solo para agentes
    denied = await client.patch(f"/tickets/{ticket.ticket_id}", headers=await login(client, "ana"),
                                json={"status": "RESOLVED"})
    allowed = await client.patch(f"/tickets/{ticket.ticket_id}", headers=await login(client, "ag"),
                                 json={"status": "RESOLVED"})

    assert denied.status_code == 403 and allowed.status_code == 200
    async with AsyncSessionLocal() as session:
        logs = (await session.exec(select(AuditLog).where(
            AuditLog.action.in_([AuditAction.UPDATE, AuditAction.TRANSITION])
        ))).all()
    assert [log.user_id for log in logs] == [agent.id]


async def test_requester_cannot_resolve_even_via_an_invalid_jump(client, make_user, make_ticket, login):
    ana = await make_user("ana", UserRole.REQUESTER)
    ticket = await make_ticket(ana)  # OPEN

    resp = await client.patch(f"/tickets/{ticket.ticket_id}", headers=await login(client, "ana"),
                              json={"status": "RESOLVED"})

    assert resp.status_code in (403, 409)  # el flujo valida la transición antes que el permiso
    assert (await _fetch_ticket(ticket.ticket_id)).status == TicketStatus.OPEN


async def test_comments_follow_ticket_visibility_and_cannot_claim_to_be_ai(client, make_user, make_ticket, login):
    ana = await make_user("ana", UserRole.REQUESTER)
    bob = await make_user("bob", UserRole.REQUESTER)
    anas, bobs = await make_ticket(ana), await make_ticket(bob)
    headers = await login(client, "ana")

    own = await client.post(f"/tickets/{anas.ticket_id}/comments", headers=headers,
                            json={"content": "hola", "is_ai_generated": True})
    other = await client.post(f"/tickets/{bobs.ticket_id}/comments", headers=headers, json={"content": "hola"})

    assert own.status_code == 200 and other.status_code == 404
    from backend.models import TicketComment
    async with AsyncSessionLocal() as session:
        comment = (await session.exec(select(TicketComment))).one()
    assert comment.is_ai_generated is False and comment.author_id == ana.id


@pytest.mark.parametrize("method, path", [
    ("POST", "/tickets/SOC-X/chat"),
    ("GET", "/tickets/stats/summary"),
    ("GET", "/metrics/"),
    ("PATCH", "/metrics/flags/ai_auto_classification"),
])
async def test_agent_only_routes_reject_requesters(client, make_user, login, method, path):
    await make_user("ana", UserRole.REQUESTER)

    resp = await client.request(method, path, headers=await login(client, "ana"), json={"enabled": True})

    assert resp.status_code == 403


async def test_flags_can_only_be_changed_by_admin(client, make_user, login):
    await make_user("ag", UserRole.AGENT)

    resp = await client.patch("/metrics/flags/ai_auto_classification", headers=await login(client, "ag"),
                              json={"enabled": True})

    assert resp.status_code == 403


# ═══ Límite de intentos de login ══════════════════════════════════════════════════════════

async def test_login_is_blocked_after_five_failures_even_with_the_right_password(client, make_user):
    await make_user("ana")
    bad = {"username": "ana", "password": "nope-nope-nope"}

    codes = [(await client.post("/auth/login", data=bad)).status_code for _ in range(5)]
    blocked = await client.post("/auth/login", data={"username": "ana", "password": PASSWORD})

    assert codes == [401] * 5
    assert blocked.status_code == 429 and "Retry-After" in blocked.headers


async def test_blocking_one_username_does_not_block_another(client, make_user):
    await make_user("ana")
    await make_user("bob")
    for _ in range(5):
        await client.post("/auth/login", data={"username": "ana", "password": "nope-nope-nope"})

    resp = await client.post("/auth/login", data={"username": "bob", "password": PASSWORD})

    assert resp.status_code == 200


async def test_successful_login_clears_the_failure_count(client, make_user):
    await make_user("ana")
    for _ in range(4):
        await client.post("/auth/login", data={"username": "ana", "password": "nope-nope-nope"})
    assert (await client.post("/auth/login", data={"username": "ana", "password": PASSWORD})).status_code == 200

    for _ in range(4):
        await client.post("/auth/login", data={"username": "ana", "password": "nope-nope-nope"})

    assert (await client.post("/auth/login", data={"username": "ana", "password": PASSWORD})).status_code == 200


# ═══ CORS ═════════════════════════════════════════════════════════════════════════════════

async def test_cors_allows_configured_origin_only(client):
    preflight = {"Access-Control-Request-Method": "GET", "Access-Control-Request-Headers": "authorization"}

    good = await client.options("/tickets/", headers={"Origin": "http://localhost:3000", **preflight})
    evil = await client.options("/tickets/", headers={"Origin": "https://evil.example", **preflight})

    assert good.headers.get("access-control-allow-origin") == "http://localhost:3000"
    assert "access-control-allow-origin" not in evil.headers


# ═══ Web ══════════════════════════════════════════════════════════════════════════════════

async def _web_login(web, username: str, password: str = PASSWORD):
    return await web.post("/login", data={"username": username, "password": password})


@pytest.mark.parametrize("method, path", [
    ("GET", "/"), ("GET", "/tickets"), ("GET", "/tickets/new"), ("GET", "/tickets/SOC-X"), ("GET", "/flags"),
    ("POST", "/tickets/new"), ("POST", "/tickets/SOC-X/status"),
])
async def test_web_pages_redirect_to_login_without_session(web, method, path):
    resp = await web.request(method, path)

    assert resp.status_code == 303 and resp.headers["location"] == "/login"


async def test_web_login_page_is_public(web):
    resp = await web.get("/login")

    assert resp.status_code == 200 and "Iniciar sesión" in resp.text


async def test_web_wrong_password_shows_error_and_creates_no_session(web, make_user):
    await make_user("ana")

    resp = await _web_login(web, "ana", "nope-nope-nope")

    assert resp.status_code == 200 and "incorrectos" in resp.text
    assert (await web.get("/")).status_code == 303


async def test_web_login_logout_cycle(web, make_user):
    await make_user("ana")

    login = await _web_login(web, "ana")
    home = await web.get("/")
    logout = await web.post("/logout")
    after = await web.get("/")

    assert login.status_code == 303 and login.headers["location"] == "/"
    assert home.status_code == 200 and "Ana" in home.text
    assert logout.status_code == 303
    assert after.status_code == 303 and after.headers["location"] == "/login"


async def test_web_session_dies_when_user_is_deactivated(web, make_user):
    from backend.models import User

    ana = await make_user("ana")
    await _web_login(web, "ana")
    async with AsyncSessionLocal() as session:
        (await session.get(User, ana.id)).is_active = False
        await session.commit()

    assert (await web.get("/")).status_code == 303


async def test_web_requester_creates_ticket_with_forced_priority(web, make_user):
    ana = await make_user("ana", UserRole.REQUESTER)
    await _web_login(web, "ana")

    resp = await web.post("/tickets/new", data={
        "title": "Impresora rota", "description": "No imprime", "severity": "CRITICAL", "category": "MALWARE",
    })

    assert resp.status_code == 303
    ticket = await _fetch_ticket(resp.headers["location"].rsplit("/", 1)[-1])
    assert ticket.requester_id == ana.id and ticket.severity == "MEDIUM" and ticket.category == "OTHER"
    assert (await web.get(resp.headers["location"])).status_code == 200  # el ticket quedó guardado


async def test_web_rejects_invalid_ticket_with_a_message(web, make_user):
    await make_user("ana")
    await _web_login(web, "ana")

    resp = await web.post("/tickets/new", data={"title": "x" * 300, "description": "d"})

    assert resp.status_code == 200 and "Revisa los datos" in resp.text


async def test_web_requester_cannot_open_someone_elses_ticket(web, make_user, make_ticket):
    await make_user("ana")
    bob = await make_user("bob")
    bobs = await make_ticket(bob, "secreto de Bob")
    await _web_login(web, "ana")

    resp = await web.get(f"/tickets/{bobs.ticket_id}")

    assert "not found" in resp.text and "secreto de Bob" not in resp.text


async def test_web_list_and_dashboard_are_scoped_to_the_requester(web, make_user, make_ticket):
    ana = await make_user("ana")
    bob = await make_user("bob")
    await make_ticket(ana, "de Ana")
    await make_ticket(bob, "de Bob")
    await _web_login(web, "ana")

    for path in ("/", "/tickets"):
        page = (await web.get(path)).text
        assert "de Ana" in page and "de Bob" not in page


async def test_web_dashboard_charts_only_count_what_the_user_may_see(web, make_user, make_ticket):
    from backend.models import utcnow

    ana = await make_user("ana", UserRole.REQUESTER)
    bob = await make_user("bob", UserRole.REQUESTER)
    await make_user("ag", UserRole.AGENT)
    await make_ticket(ana, "de Ana")
    await make_ticket(bob, "de Bob 1")
    await make_ticket(bob, "de Bob 2")
    today = utcnow().strftime("%d/%m/%Y")

    await _web_login(web, "ana")
    requester_page = (await web.get("/")).text
    await web.post("/logout")
    await _web_login(web, "ag")
    agent_page = (await web.get("/")).text

    assert f"{today}: 1 tickets" in requester_page and f"{today}: 3 tickets" not in requester_page
    assert f"{today}: 3 tickets" in agent_page
    assert 'class="chart"' in requester_page and "Por severidad" in requester_page


async def test_web_login_page_has_the_approved_look(web):
    page = (await web.get("/login")).text

    assert "login-logo" in page and "login-wrap" in page and "#0a0a0a" in page
    assert "SISTEMA DE TICKETS" not in page


async def test_web_escapes_ticket_content(web, make_user, make_ticket):
    ana = await make_user("ana")
    await make_ticket(ana, '<img src=x onerror="alert(1)">')
    await _web_login(web, "ana")

    page = (await web.get("/tickets")).text

    assert "<img src=x" not in page and "&lt;img src=x" in page


async def test_web_status_change_is_post_only_and_agent_only(web, make_user, make_ticket):
    ana = await make_user("ana")
    ticket = await make_ticket(ana)
    await _web_login(web, "ana")

    denied = await web.post(f"/tickets/{ticket.ticket_id}/status", data={"status": "RESOLVED"})
    old_get = await web.get(f"/tickets/{ticket.ticket_id}/status/RESOLVED")

    assert denied.status_code == 403
    assert old_get.status_code in (404, 405)  # el enlace GET que cambiaba datos ya no existe
    assert (await _fetch_ticket(ticket.ticket_id)).status == TicketStatus.OPEN


async def test_web_agent_changes_status(web, make_user, make_ticket):
    await make_user("ag", UserRole.AGENT)
    ticket = await make_ticket()
    await _web_login(web, "ag")

    resp = await web.post(f"/tickets/{ticket.ticket_id}/status", data={"status": "IN_PROGRESS"})

    assert resp.status_code == 303
    assert (await _fetch_ticket(ticket.ticket_id)).status == TicketStatus.IN_PROGRESS


async def test_web_ticket_page_has_no_ai_chat_and_only_agents_resolve(web, make_user, make_ticket):
    ana = await make_user("ana", UserRole.REQUESTER)
    await make_user("ag", UserRole.AGENT)
    ticket = await make_ticket(ana, status=TicketStatus.IN_PROGRESS)  # desde aquí sí se puede resolver

    await _web_login(web, "ana")
    requester_page = (await web.get(f"/tickets/{ticket.ticket_id}")).text
    await web.post("/logout")
    await _web_login(web, "ag")
    agent_page = (await web.get(f"/tickets/{ticket.ticket_id}")).text

    assert "Resolve" not in requester_page and "Resolve" in agent_page
    assert "API_TOKEN" not in agent_page and "SOC-AI" not in agent_page


async def test_web_only_offers_transitions_the_workflow_allows(web, make_user, make_ticket):
    await make_user("ag", UserRole.AGENT)
    opened = await make_ticket()  # OPEN: no se puede resolver directamente
    in_progress = await make_ticket(status=TicketStatus.IN_PROGRESS)
    await _web_login(web, "ag")

    open_page = (await web.get(f"/tickets/{opened.ticket_id}")).text
    progress_page = (await web.get(f"/tickets/{in_progress.ticket_id}")).text

    assert "In Progress" in open_page and "Resolve" not in open_page
    assert "Resolve" in progress_page


async def test_web_invalid_transition_shows_the_reason_instead_of_a_500(web, make_user, make_ticket):
    await make_user("ag", UserRole.AGENT)
    ticket = await make_ticket()  # OPEN -> RESOLVED no está permitido (se fuerza el POST a mano)
    await _web_login(web, "ag")

    resp = await web.post(f"/tickets/{ticket.ticket_id}/status", data={"status": "RESOLVED"})
    page = await web.get(resp.headers["location"])

    assert resp.status_code == 303 and "err=" in resp.headers["location"]
    assert "no está permitido" in page.text
    assert (await _fetch_ticket(ticket.ticket_id)).status == TicketStatus.OPEN


async def test_web_flags_page_is_admin_only(web, make_user):
    await make_user("ag", UserRole.AGENT)
    await make_user("root", UserRole.ADMIN)

    await _web_login(web, "ag")
    agent = await web.get("/flags")
    await web.post("/logout")
    await _web_login(web, "root")
    admin = await web.get("/flags")

    assert agent.status_code == 403 and admin.status_code == 200


async def test_web_login_is_rate_limited(web, make_user):
    await make_user("ana")
    for _ in range(5):
        await _web_login(web, "ana", "nope-nope-nope")

    resp = await _web_login(web, "ana")  # contraseña correcta, pero ya bloqueado

    assert resp.status_code == 200 and "Demasiados intentos" in resp.text
    assert (await web.get("/")).status_code == 303


async def test_web_comment_thread_for_requester_agent_and_admin(web, make_user, make_ticket):
    ana = await make_user("ana", UserRole.REQUESTER)
    await make_user("ag", UserRole.AGENT)
    await make_user("adm", UserRole.ADMIN)
    ticket = await make_ticket(ana)
    url = f"/tickets/{ticket.ticket_id}"

    await _web_login(web, "ana")
    r = await web.post(f"{url}/comments", data={"content": "La impresora sigue sin imprimir"})
    assert r.status_code == 303 and r.headers["location"] == url
    await web.post("/logout")

    await _web_login(web, "ag")
    await web.post(f"{url}/comments", data={"content": "Reviso el driver"})
    await web.post(f"{url}/comments", data={"content": "Posible fallo del spooler", "is_internal": "1"})
    agent_page = (await web.get(url)).text
    await web.post("/logout")

    await _web_login(web, "adm")
    await web.post(f"{url}/comments", data={"content": "Escalo a infraestructura"})
    admin_page = (await web.get(url)).text
    await web.post("/logout")

    await _web_login(web, "ana")
    requester_page = (await web.get(url)).text

    assert "Comentarios (3)" in agent_page and "Posible fallo del spooler" in agent_page
    assert "Comentarios (4)" in admin_page
    assert "Comentarios (3)" in requester_page
    assert "Reviso el driver" in requester_page and "Escalo a infraestructura" in requester_page
    assert "Posible fallo del spooler" not in requester_page and "Nota interna" not in requester_page


async def test_web_requester_cannot_post_internal_note_or_comment_on_foreign_ticket(web, make_user, make_ticket):
    ana = await make_user("ana", UserRole.REQUESTER)
    bob = await make_user("bob", UserRole.REQUESTER)
    ticket = await make_ticket(bob)
    url = f"/tickets/{ticket.ticket_id}"

    await _web_login(web, "ana")
    assert (await web.post(f"{url}/comments", data={"content": "intruso"})).status_code == 404

    own = await make_ticket(ana)
    await web.post(f"/tickets/{own.ticket_id}/comments", data={"content": "mía", "is_internal": "1"})
    assert "Comentarios (1)" in (await web.get(f"/tickets/{own.ticket_id}")).text  # el flag interno se ignora
