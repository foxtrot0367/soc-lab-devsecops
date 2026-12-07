"""Panel web de usuarios (/admin/users): solo administradores."""
import pytest
from sqlmodel import select

from backend.database import AsyncSessionLocal
from backend.models import AuditAction, AuditLog, User, UserRole

PASSWORD = "correct-horse-battery"
NEW_USER = {"username": "carla", "full_name": "Carla Ruiz", "email": "carla@example.com",
            "role": "AGENT", "password": "una-clave-larga-1"}


async def _login(web, username, password=PASSWORD):
    return await web.post("/login", data={"username": username, "password": password})


async def _user(username):
    async with AsyncSessionLocal() as session:
        return (await session.exec(select(User).where(User.username == username))).first()


@pytest.mark.parametrize("method, path", [
    ("GET", "/admin/users"), ("POST", "/admin/users"),
    ("POST", "/admin/users/1/role"), ("POST", "/admin/users/1/active"),
])
async def test_admin_pages_require_login(web, method, path):
    resp = await web.request(method, path)

    assert resp.status_code == 303 and resp.headers["location"] == "/login"


@pytest.mark.parametrize("role", [UserRole.REQUESTER, UserRole.AGENT])
async def test_non_admins_get_403_everywhere_and_change_nothing(web, make_user, role):
    await make_user("u", role)
    victim = await make_user("victim", UserRole.AGENT)
    await _login(web, "u")

    assert (await web.get("/admin/users")).status_code == 403
    assert (await web.post("/admin/users", data=NEW_USER)).status_code == 403
    assert (await web.post(f"/admin/users/{victim.id}/role", data={"role": "ADMIN"})).status_code == 403
    assert (await web.post(f"/admin/users/{victim.id}/active")).status_code == 403
    assert await _user("carla") is None
    refreshed = await _user("victim")
    assert refreshed.role == UserRole.AGENT and refreshed.is_active


async def test_admin_sees_the_list_and_the_nav_link(web, make_user):
    await make_user("root", UserRole.ADMIN)
    await make_user("ana", UserRole.REQUESTER)
    await _login(web, "root")

    page = (await web.get("/admin/users")).text

    assert "ana@example.com" in page and 'href="/admin/users"' in page and "Crear usuario" in page
    assert "hashed_password" not in page and "$2b$" not in page


async def test_admin_creates_a_user_who_can_log_in_and_it_is_audited(web, make_user):
    root = await make_user("root", UserRole.ADMIN)
    await _login(web, "root")

    resp = await web.post("/admin/users", data=NEW_USER)

    assert resp.status_code == 303 and "msg=" in resp.headers["location"]
    carla = await _user("carla")
    assert carla.role == UserRole.AGENT and carla.hashed_password != NEW_USER["password"]
    async with AsyncSessionLocal() as session:
        logs = (await session.exec(select(AuditLog).where(AuditLog.entity_type == "user",
                                                          AuditLog.action == AuditAction.CREATE))).all()
    assert [log.user_id for log in logs] == [root.id]
    await web.post("/logout")
    assert (await _login(web, "carla", NEW_USER["password"])).headers["location"] == "/"


@pytest.mark.parametrize("override", [{"password": "corta"}, {"password": "x" * 73}, {"role": "SUPERUSER"}])
async def test_invalid_data_creates_nothing_and_shows_an_error(web, make_user, override):
    await make_user("root", UserRole.ADMIN)
    await _login(web, "root")

    resp = await web.post("/admin/users", data={**NEW_USER, **override})

    assert resp.status_code == 303 and "err=" in resp.headers["location"]
    assert await _user("carla") is None


async def test_duplicate_username_or_email_is_reported_and_keeps_working(web, make_user):
    await make_user("root", UserRole.ADMIN)
    await make_user("carla", UserRole.REQUESTER)
    await _login(web, "root")

    dup_name = await web.post("/admin/users", data=NEW_USER)
    dup_mail = await web.post("/admin/users", data={**NEW_USER, "username": "otra", "email": "carla@example.com"})

    assert "err=" in dup_name.headers["location"] and "err=" in dup_mail.headers["location"]
    assert (await web.get("/admin/users")).status_code == 200


async def test_admin_changes_role_and_deactivates_and_the_user_loses_access(web, make_user):
    from httpx import ASGITransport, AsyncClient
    from api.main import fh_app

    await make_user("root", UserRole.ADMIN)
    ana = await make_user("ana", UserRole.REQUESTER)
    await _login(web, "root")

    await web.post(f"/admin/users/{ana.id}/role", data={"role": "AGENT"})
    assert (await _user("ana")).role == UserRole.AGENT

    async with AsyncClient(transport=ASGITransport(app=fh_app), base_url="http://test",
                           follow_redirects=False) as other:
        await _login(other, "ana")
        assert (await other.get("/tickets")).status_code == 200
        await web.post(f"/admin/users/{ana.id}/active")  # desactivar
        assert (await other.get("/tickets")).status_code == 303  # su sesión muere al instante
        assert "incorrectos" in (await _login(other, "ana")).text

    await web.post(f"/admin/users/{ana.id}/active")  # reactivar
    assert (await _user("ana")).is_active


async def test_admin_cannot_demote_or_deactivate_themselves(web, make_user):
    root = await make_user("root", UserRole.ADMIN)
    await _login(web, "root")

    r1 = await web.post(f"/admin/users/{root.id}/role", data={"role": "REQUESTER"})
    r2 = await web.post(f"/admin/users/{root.id}/active")

    assert "err=" in r1.headers["location"] and "err=" in r2.headers["location"]
    me = await _user("root")
    assert me.role == UserRole.ADMIN and me.is_active


async def test_unknown_user_and_invalid_role_are_handled(web, make_user):
    await make_user("root", UserRole.ADMIN)
    await make_user("ana", UserRole.REQUESTER)
    await _login(web, "root")
    ana = await _user("ana")

    gone = await web.post("/admin/users/9999/role", data={"role": "AGENT"})
    bad = await web.post(f"/admin/users/{ana.id}/role", data={"role": "ROOT"})

    assert "err=" in gone.headers["location"] and "err=" in bad.headers["location"]
    assert (await _user("ana")).role == UserRole.REQUESTER


async def test_messages_in_the_url_are_escaped(web, make_user):
    await make_user("root", UserRole.ADMIN)
    await _login(web, "root")

    page = (await web.get("/admin/users", params={"msg": "<script>alert(1)</script>"})).text

    assert "<script>alert(1)</script>" not in page
