"""Búsqueda, filtros y paginación de tickets (API y web)."""
import pytest
import pytest_asyncio

from backend.models import Severity, TicketCategory, TicketStatus, UserRole

PASSWORD = "correct-horse-battery"


@pytest_asyncio.fixture
async def corpus(make_user, make_ticket):
    ana = await make_user("ana", UserRole.REQUESTER)
    bob = await make_user("bob", UserRole.REQUESTER)
    await make_user("ag", UserRole.AGENT)
    await make_ticket(ana, "VPN caída en Bogotá", description="No conecta desde casa", source_ip="10.0.0.5")
    await make_ticket(ana, "Impresora sin tinta", severity=Severity.LOW, category=TicketCategory.ENDPOINT)
    await make_ticket(bob, "Phishing en finanzas", severity=Severity.HIGH, category=TicketCategory.PHISHING,
                      status=TicketStatus.IN_PROGRESS)
    await make_ticket(bob, "100% de CPU en el servidor", description="uso_alto sostenido")
    return ana, bob


async def _titles(client, headers, **params):
    resp = await client.get("/tickets/", headers=headers, params=params)
    assert resp.status_code == 200, resp.text
    return sorted(t["title"] for t in resp.json()), int(resp.headers["X-Total-Count"])


async def test_search_matches_title_description_and_ip(client, corpus, login):
    h = await login(client, "ag")

    assert (await _titles(client, h, q="vpn"))[0] == ["VPN caída en Bogotá"]            # título, sin distinguir mayúsculas
    assert (await _titles(client, h, q="desde casa"))[0] == ["VPN caída en Bogotá"]       # descripción
    assert (await _titles(client, h, q="10.0.0.5"))[0] == ["VPN caída en Bogotá"]         # IP
    assert (await _titles(client, h, q="zzz"))[0] == []


async def test_search_treats_like_wildcards_as_plain_text(client, corpus, login):
    h = await login(client, "ag")

    assert (await _titles(client, h, q="%"))[0] == ["100% de CPU en el servidor"]  # solo el que tiene un % real
    assert (await _titles(client, h, q="_"))[0] == ["100% de CPU en el servidor"]  # solo "uso_alto"
    assert (await _titles(client, h, q="a_c"))[0] == []                              # '_' no es "cualquier letra"


async def test_filters_combine(client, corpus, login):
    h = await login(client, "ag")

    assert (await _titles(client, h, severity="HIGH"))[0] == ["Phishing en finanzas"]
    assert (await _titles(client, h, status="IN_PROGRESS", category="PHISHING"))[0] == ["Phishing en finanzas"]
    assert (await _titles(client, h, severity="HIGH", category="ENDPOINT"))[0] == []


async def test_requester_search_never_reaches_other_peoples_tickets(client, corpus, login):
    h = await login(client, "ana")

    titles, total = await _titles(client, h, q="Phishing")
    assert titles == [] and total == 0
    assert (await _titles(client, h))[1] == 2


async def test_pagination_has_no_overlaps_and_reports_the_total(client, make_user, make_ticket, login):
    await make_user("ag", UserRole.AGENT)
    for i in range(25):
        await make_ticket(None, f"T{i:02d}")
    h = await login(client, "ag")

    first, total = await _titles(client, h, limit=10, offset=0)
    second, _ = await _titles(client, h, limit=10, offset=10)
    third, _ = await _titles(client, h, limit=10, offset=20)

    assert total == 25 and (len(first), len(second), len(third)) == (10, 10, 5)
    assert len(set(first) | set(second) | set(third)) == 25


@pytest.mark.parametrize("params", [{"limit": 0}, {"limit": 201}, {"offset": -1}, {"q": "x" * 101}, {"status": "NOPE"}])
async def test_invalid_query_params_are_422(client, make_user, login, params):
    await make_user("ag", UserRole.AGENT)

    resp = await client.get("/tickets/", headers=await login(client, "ag"), params=params)

    assert resp.status_code == 422


# ─── Web ──────────────────────────────────────────────────────────────────────────────────

async def _web_login(web, username):
    await web.post("/login", data={"username": username, "password": PASSWORD})


async def test_web_list_filters_by_text_and_status(web, corpus):
    await _web_login(web, "ag")

    page = (await web.get("/tickets", params={"q": "impresora"})).text
    assert "Impresora sin tinta" in page and "VPN caída" not in page

    page = (await web.get("/tickets", params={"status": "IN_PROGRESS"})).text
    assert "Phishing en finanzas" in page and "Impresora" not in page


async def test_web_list_ignores_unknown_filters_and_keeps_the_page_working(web, corpus):
    await _web_login(web, "ag")

    resp = await web.get("/tickets", params={"status": "NOPE", "severity": "??", "page": "-5"})

    assert resp.status_code == 200 and "4 tickets" in resp.text


async def test_web_pagination_links_keep_the_filters(web, make_user, make_ticket):
    await make_user("ag", UserRole.AGENT)
    for i in range(45):
        await make_ticket(None, f"Caso {i:02d}", severity=Severity.HIGH)
    await _web_login(web, "ag")

    first = (await web.get("/tickets", params={"severity": "HIGH"})).text
    last = (await web.get("/tickets", params={"severity": "HIGH", "page": "99"})).text

    assert "45 tickets · página 1 de 3" in first
    assert "/tickets?severity=HIGH&amp;page=2" in first or "/tickets?severity=HIGH&page=2" in first
    assert "página 3 de 3" in last and "Siguiente" not in last and "Anterior" in last


async def test_web_search_text_is_escaped_in_the_form(web, corpus):
    await _web_login(web, "ag")

    page = (await web.get("/tickets", params={"q": '"><script>alert(1)</script>'})).text

    assert "<script>alert(1)</script>" not in page


async def test_web_requester_sees_my_tickets_and_only_their_own(web, corpus):
    await _web_login(web, "ana")

    page = (await web.get("/tickets", params={"q": "Phishing"})).text
    own = (await web.get("/tickets")).text

    assert "Phishing en finanzas" not in page and "No hay tickets" in page
    assert "Mis tickets" in own and "2 tickets" in own
