from datetime import timedelta

import jwt
import pytest

from backend import security
from backend.config import get_settings
from backend.models import UserRole, utcnow

PASSWORD = "correct-horse-battery"


# ─── Login ────────────────────────────────────────────────────────────────────────────────

async def test_login_returns_token_and_me_hides_password_hash(client, make_user, login):
    await make_user("ana", UserRole.AGENT)

    headers = await login(client, "ana")
    me = await client.get("/auth/me", headers=headers)

    assert me.status_code == 200
    body = me.json()
    assert body["username"] == "ana" and body["role"] == "AGENT"
    assert "hashed_password" not in body and "password" not in body


async def test_login_wrong_password_and_unknown_user_look_identical(client, make_user):
    await make_user("ana")

    wrong = await client.post("/auth/login", data={"username": "ana", "password": "nope-nope-nope"})
    unknown = await client.post("/auth/login", data={"username": "ghost", "password": "nope-nope-nope"})

    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


async def test_inactive_user_cannot_login(client, make_user):
    await make_user("ana", is_active=False)

    resp = await client.post("/auth/login", data={"username": "ana", "password": PASSWORD})

    assert resp.status_code == 401


async def test_login_writes_audit_log(client, make_user):
    from sqlmodel import select
    from backend.database import AsyncSessionLocal
    from backend.models import AuditAction, AuditLog

    user = await make_user("ana")
    await client.post("/auth/login", data={"username": "ana", "password": PASSWORD})

    async with AsyncSessionLocal() as session:
        logs = (await session.exec(select(AuditLog).where(AuditLog.action == AuditAction.LOGIN))).all()
    assert [log.user_id for log in logs] == [user.id]


# ─── Tokens ───────────────────────────────────────────────────────────────────────────────

async def test_missing_token_is_401(client):
    assert (await client.get("/auth/me")).status_code == 401
    assert (await client.get("/users/")).status_code == 401


def _token(sub, secret=None, **claims):
    payload = {"sub": str(sub), "exp": utcnow() + timedelta(minutes=5), **claims}
    return jwt.encode(payload, secret or get_settings().jwt_secret, algorithm="HS256")


async def test_expired_token_is_401(client, make_user):
    user = await make_user("ana")
    token = _token(user.id, exp=utcnow() - timedelta(seconds=5))

    resp = await client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 401


async def test_token_signed_with_other_secret_is_401(client, make_user):
    user = await make_user("ana")
    token = _token(user.id, secret="another-secret-" + "y" * 40)

    resp = await client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 401


async def test_unsigned_token_is_401(client, make_user):
    user = await make_user("ana")
    token = jwt.encode({"sub": str(user.id), "exp": utcnow() + timedelta(minutes=5)}, key=None, algorithm="none")

    resp = await client.get("/auth/me", headers={"Authorization": f"Bearer {token}"})

    assert resp.status_code == 401


async def test_token_of_deactivated_user_stops_working(client, make_user, login):
    from backend.database import AsyncSessionLocal
    from backend.models import User

    user = await make_user("ana")
    headers = await login(client, "ana")
    async with AsyncSessionLocal() as session:
        db_user = await session.get(User, user.id)
        db_user.is_active = False
        await session.commit()

    assert (await client.get("/auth/me", headers=headers)).status_code == 401


async def test_role_comes_from_database_not_from_token(client, make_user):
    user = await make_user("ana", UserRole.REQUESTER)
    forged = _token(user.id, role="ADMIN")  # token firmado bien, pero con un rol que el usuario no tiene

    resp = await client.get("/users/", headers={"Authorization": f"Bearer {forged}"})

    assert resp.status_code == 403


# ─── Roles y gestión de usuarios ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("role, expected", [
    (UserRole.REQUESTER, 403),
    (UserRole.AGENT, 403),
    (UserRole.ADMIN, 200),
])
async def test_only_admin_can_list_users(client, make_user, login, role, expected):
    await make_user("u", role)
    headers = await login(client, "u")

    assert (await client.get("/users/", headers=headers)).status_code == expected


async def test_admin_creates_user_who_can_then_login(client, make_user, login):
    await make_user("root", UserRole.ADMIN)
    headers = await login(client, "root")

    created = await client.post("/users/", headers=headers, json={
        "username": "bob", "email": "bob@example.com", "full_name": "Bob",
        "role": "AGENT", "password": "a-long-enough-pass",
    })

    assert created.status_code == 201
    assert "hashed_password" not in created.json() and "password" not in created.json()
    assert (await client.post("/auth/login", data={"username": "bob", "password": "a-long-enough-pass"})
            ).status_code == 200


async def test_duplicate_username_is_409_and_session_stays_usable(client, make_user, login):
    await make_user("root", UserRole.ADMIN)
    headers = await login(client, "root")
    body = {"username": "bob", "email": "bob@example.com", "full_name": "Bob", "password": "a-long-enough-pass"}

    assert (await client.post("/users/", headers=headers, json=body)).status_code == 201
    assert (await client.post("/users/", headers=headers, json=body)).status_code == 409
    assert (await client.get("/users/", headers=headers)).status_code == 200


@pytest.mark.parametrize("password", ["short", "x" * 73])
async def test_password_length_limits_are_422(client, make_user, login, password):
    await make_user("root", UserRole.ADMIN)
    headers = await login(client, "root")

    resp = await client.post("/users/", headers=headers, json={
        "username": "bob", "email": "bob@example.com", "full_name": "Bob", "password": password,
    })

    assert resp.status_code == 422


async def test_admin_cannot_remove_own_admin_access(client, make_user, login):
    root = await make_user("root", UserRole.ADMIN)
    headers = await login(client, "root")

    demote = await client.patch(f"/users/{root.id}", headers=headers, json={"role": "AGENT"})
    deactivate = await client.patch(f"/users/{root.id}", headers=headers, json={"is_active": False})

    assert demote.status_code == deactivate.status_code == 400


async def test_admin_can_change_another_users_role(client, make_user, login):
    await make_user("root", UserRole.ADMIN)
    other = await make_user("ana", UserRole.REQUESTER)
    headers = await login(client, "root")

    resp = await client.patch(f"/users/{other.id}", headers=headers, json={"role": "AGENT"})

    assert resp.status_code == 200 and resp.json()["role"] == "AGENT"


# ─── security.py ──────────────────────────────────────────────────────────────────────────

def test_password_hash_roundtrip_and_salt():
    h1, h2 = security.hash_password(PASSWORD), security.hash_password(PASSWORD)

    assert h1 != h2  # sal distinta en cada hash
    assert security.verify_password(PASSWORD, h1)
    assert not security.verify_password("otra-contraseña", h1)


def test_verify_password_rejects_over_72_bytes_and_garbage_hash():
    assert not security.verify_password("x" * 100, security.hash_password(PASSWORD))
    assert not security.verify_password(PASSWORD, "not-a-bcrypt-hash")


@pytest.mark.parametrize("weak", ["", "change-me-in-production", "corto"])
def test_weak_secret_key_is_rejected(monkeypatch, weak):
    """SECRET_KEY autentica los webhooks: el valor de ejemplo del repositorio no puede valer."""
    monkeypatch.setattr(get_settings(), "secret_key", weak)

    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        security.require_strong_secret_key()


def test_strong_secret_key_is_accepted():
    assert security.require_strong_secret_key() == get_settings().secret_key


def test_short_jwt_secret_is_rejected(monkeypatch):
    monkeypatch.setattr(get_settings(), "jwt_secret", "corto")

    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        security.require_jwt_secret()
