import structlog
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.database import init_db
from backend.config import get_settings
from .routes.tickets import router as tickets_router
from .routes.metrics import router as metrics_router
from .routes.webhooks import router as webhooks_router
from .routes.auth import router as auth_router
from .routes.users import router as users_router
from .routes.intake import router as intake_router
from .routes.siem import router as siem_router
from backend.security import require_jwt_secret, require_strong_secret_key
from web.layout import fh_app
from web import admin, auth, dashboard, tickets, flags, reports, siem  # noqa: F401 — registran sus rutas en `rt`

log = structlog.get_logger(__name__)
settings = get_settings()


# ─── FastAPI REST API ─────────────────────────────────────────────────────────

api = FastAPI(title="SOC Tickets API", version="0.1.0", docs_url="/docs")
api.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["GET", "POST", "PATCH", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["X-Total-Count"],
)
api.include_router(tickets_router)
api.include_router(metrics_router)
api.include_router(webhooks_router)
api.include_router(auth_router)
api.include_router(users_router)
api.include_router(intake_router)
api.include_router(siem_router)

fh_app.mount("/api", api)


@asynccontextmanager
async def lifespan(app):
    require_jwt_secret()  # falla al arrancar si JWT_SECRET falta o es corto
    require_strong_secret_key()  # ídem para SECRET_KEY, que autentica los webhooks
    if settings.sentry_dsn:
        import sentry_sdk
        from sentry_sdk.integrations.fastapi import FastApiIntegration
        from sentry_sdk.integrations.sqlalchemy import SqlalchemyIntegration
        sentry_sdk.init(
            dsn=settings.sentry_dsn,
            traces_sample_rate=settings.sentry_traces_sample_rate,
            integrations=[FastApiIntegration(), SqlalchemyIntegration()],
            environment="production" if not settings.debug else "development",
        )
        log.info("sentry_initialized")

    await init_db()
    from backend.scheduler import start_scheduler, stop_scheduler
    start_scheduler()
    log.info("soc_tickets_started", port=settings.api_port)
    yield
    stop_scheduler()

fh_app.router.lifespan_context = lifespan


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(fh_app, host=settings.api_host, port=settings.api_port)
