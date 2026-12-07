from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlmodel.ext.asyncio.session import AsyncSession
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.orm import sessionmaker
from .config import get_settings
import backend.models  # noqa: F401 — registra todos los modelos en SQLModel.metadata

settings = get_settings()

engine = create_async_engine(
    settings.database_url,
    echo=settings.debug,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
)

AsyncSessionLocal = sessionmaker(
    engine, class_=AsyncSession, expire_on_commit=False
)


async def init_db() -> None:
    """Verifica que la base esté en la última migración; el esquema lo gestiona Alembic."""
    root = Path(__file__).resolve().parent.parent
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "migrations"))
    head = ScriptDirectory.from_config(cfg).get_current_head()

    async with engine.connect() as conn:
        try:
            current = (await conn.execute(text("SELECT version_num FROM alembic_version"))).scalar()
        except ProgrammingError:  # la tabla alembic_version no existe: base sin migrar
            current = None

    if current != head:
        raise RuntimeError(
            f"Base de datos en la versión {current!r}, se esperaba {head!r}. "
            "Ejecuta `make migrate` (alembic upgrade head)."
        )


async def get_session():
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
