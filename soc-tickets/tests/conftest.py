import asyncio
import os
import tempfile
from datetime import datetime, timedelta, timezone

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import create_async_engine

# ─── Configuración de entorno: ANTES de importar cualquier módulo de `backend` ────────────
from backend.config import Settings, get_settings

_base_url = make_url(Settings().database_url)
_base_name = _base_url.database.removesuffix("_test")
# Una base por ejecución: dos suites simultáneas (otra terminal, un hook, otro worktree contra el
# mismo servidor) no se pisan. Se borra al terminar; las de ejecuciones muertas se limpian al empezar.
_test_db = f"{_base_name}_{os.getpid()}_test"
TEST_DATABASE_URL = _base_url.set(database=_test_db).render_as_string(hide_password=False)

os.environ["DATABASE_URL"] = TEST_DATABASE_URL
os.environ["JWT_SECRET"] = "test-secret-" + "x" * 40
os.environ["SECRET_KEY"] = "test-webhook-secret-" + "y" * 40
os.environ["JWT_EXPIRE_MINUTES"] = "5"
os.environ["ATTACHMENTS_DIR"] = tempfile.mkdtemp(prefix="soc-attachments-")  # nunca el directorio real
os.environ["MAX_ATTACHMENT_MB"] = "1"
os.environ["MAX_ATTACHMENTS_PER_TICKET"] = "3"
get_settings.cache_clear()

assert get_settings().database_url.rsplit("/", 1)[-1].endswith("_test"), (
    "Los tests solo pueden correr contra una base cuyo nombre termine en _test"
)

from alembic import command  # noqa: E402
from alembic.config import Config  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402

from backend.database import AsyncSessionLocal, engine  # noqa: E402
from backend.models import User, UserRole  # noqa: E402
from backend.security import hash_password  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:  # existe, pero es de otro usuario
        return True
    return True


async def _admin_connection():
    admin_url = _base_url.set(database="postgres").render_as_string(hide_password=False)
    return create_async_engine(admin_url, isolation_level="AUTOCOMMIT")


async def _ensure_test_database() -> None:
    admin = await _admin_connection()
    async with admin.connect() as conn:
        # Limpia bases de ejecuciones anteriores cuyo proceso ya no existe
        rows = await conn.execute(
            text("SELECT datname FROM pg_database WHERE datname LIKE :p"), {"p": f"{_base_name}\\_%\\_test"}
        )
        for (name,) in rows.all():
            middle = name.removeprefix(f"{_base_name}_").removesuffix("_test")
            if middle.isdigit() and not _pid_alive(int(middle)):
                await conn.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
        await conn.execute(text(f'CREATE DATABASE "{_test_db}"'))
    await admin.dispose()


async def _drop_test_database() -> None:
    admin = await _admin_connection()
    async with admin.connect() as conn:
        await conn.execute(text(f'DROP DATABASE IF EXISTS "{_test_db}" WITH (FORCE)'))
    await admin.dispose()


@pytest_asyncio.fixture(scope="session", autouse=True)
async def _database():
    """Crea la base de pruebas desde cero con las migraciones reales."""
    await _ensure_test_database()
    async with engine.begin() as conn:
        await conn.execute(text("DROP SCHEMA public CASCADE"))
        await conn.execute(text("CREATE SCHEMA public"))

    cfg = Config(os.path.join(ROOT, "alembic.ini"))
    cfg.set_main_option("script_location", os.path.join(ROOT, "migrations"))
    # env.py usa asyncio.run(), que no puede ejecutarse dentro de un bucle activo
    await asyncio.to_thread(command.upgrade, cfg, "head")
    yield
    await engine.dispose()
    await _drop_test_database()


@pytest_asyncio.fixture(autouse=True)
async def _clean_tables(_database):
    yield
    async with engine.begin() as conn:
        await conn.execute(text(
            "TRUNCATE audit_logs, ticket_attachments, ticket_comments, tickets, users RESTART IDENTITY CASCADE"
        ))


@pytest.fixture(autouse=True)
def _reset_login_throttle():
    from backend.security import login_throttle

    login_throttle.reset()
    yield
    login_throttle.reset()


@pytest_asyncio.fixture
async def client():
    from api.main import api

    async with AsyncClient(transport=ASGITransport(app=api), base_url="http://test") as c:
        yield c


@pytest_asyncio.fixture
async def web():
    """Cliente de la web (FastHTML) con cookies; no sigue redirecciones para poder comprobarlas."""
    from api.main import fh_app

    async with AsyncClient(
        transport=ASGITransport(app=fh_app), base_url="http://test", follow_redirects=False,
    ) as c:
        yield c


@pytest.fixture
def make_ticket():
    async def _make(requester: User | None = None, title: str = "Ticket de prueba", **fields):
        from backend.models import Ticket

        async with AsyncSessionLocal() as session:
            ticket = Ticket(
                title=title,
                description=fields.pop("description", "descripción"),
                requester_id=requester.id if requester else None,
                **fields,
            )
            session.add(ticket)
            await session.commit()
            await session.refresh(ticket)
            return ticket

    return _make


@pytest.fixture
def make_user():
    async def _make(
        username: str = "user1",
        role: UserRole = UserRole.REQUESTER,
        password: str = "correct-horse-battery",
        is_active: bool = True,
    ) -> User:
        async with AsyncSessionLocal() as session:
            user = User(
                username=username,
                email=f"{username}@example.com",
                full_name=username.title(),
                role=role,
                is_active=is_active,
                hashed_password=hash_password(password),
            )
            session.add(user)
            await session.commit()
            await session.refresh(user)
            return user

    return _make


@pytest.fixture
def login():
    async def _login(client: AsyncClient, username: str, password: str = "correct-horse-battery") -> dict:
        resp = await client.post("/auth/login", data={"username": username, "password": password})
        assert resp.status_code == 200, resp.text
        return {"Authorization": f"Bearer {resp.json()['access_token']}"}

    return _login


# ─── Fixtures del servicio (lógica de SLA, flujo y asignación) ───────────────────────────

@pytest_asyncio.fixture
async def seed_staff(_database):
    """Agentes con ids 1..9 para los tests que asignan tickets a ids fijos.

    SQLite no valida claves foráneas, Postgres sí: el usuario debe existir. La secuencia se
    mueve a 100 para que los usuarios creados con `make_user` no choquen con estos ids.
    """
    async with AsyncSessionLocal() as session:
        for uid in range(1, 10):
            session.add(User(
                id=uid, username=f"staff{uid}", email=f"staff{uid}@example.com",
                full_name=f"Staff {uid}", role=UserRole.AGENT, hashed_password="x",
            ))
        await session.commit()
    async with engine.begin() as conn:
        await conn.execute(text("SELECT setval(pg_get_serial_sequence('users', 'id'), 100)"))

class Clock:
    """Reloj controlable, con zona horaria como el resto de la app."""

    def __init__(self):
        self.now = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **kwargs) -> None:
        self.now += timedelta(**kwargs)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def session_factory():
    return AsyncSessionLocal


@pytest_asyncio.fixture
async def session(session_factory):
    async with session_factory() as s:
        yield s


@pytest.fixture
def svc(session, clock):
    from backend.ticket_service import TicketService

    return TicketService(session, clock=clock)


@pytest_asyncio.fixture
async def ticket(svc):
    from backend.models import Severity, TicketCreate

    return await svc.create_ticket(
        TicketCreate(title="VPN caída", description="Sin acceso", severity=Severity.MEDIUM)
    )
