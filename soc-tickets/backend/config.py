from pydantic_settings import BaseSettings, SettingsConfigDict
from functools import lru_cache


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "SOC Ticket System"
    debug: bool = False
    secret_key: str = "change-me-in-production"

    # Firma de los JWT. Sin valor por defecto: la app no arranca si falta (ver api/main.py).
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"

    # Token estático del usuario `sistema`: solo permite crear tickets (POST /api/tickets/).
    # Vacío o de menos de 32 caracteres = desactivado.
    system_token: str = ""
    system_username: str = "sistema"
    jwt_expire_minutes: int = 60

    # Cookie de sesión de la web: poner COOKIE_SECURE=true detrás de HTTPS
    cookie_secure: bool = False

    # Orígenes que pueden llamar a la API desde un navegador (JSON en la variable CORS_ORIGINS)
    cors_origins: list[str] = ["http://localhost:3000", "http://localhost:19006"]

    # IPs de proxies que pueden fijar X-Forwarded-For (JSON en TRUSTED_PROXIES); vacío = ninguno
    trusted_proxies: list[str] = []

    database_url: str = "postgresql+asyncpg://soc:soc_pass@localhost:5432/soc_tickets"

    # Adjuntos: fuera del código web, en un directorio (volumen en Docker) propio
    attachments_dir: str = "data/attachments"
    max_attachment_mb: int = 5
    max_attachments_per_ticket: int = 10

    openai_api_key: str = ""
    openai_model: str = "gpt-4o"

    sentry_dsn: str = ""
    sentry_traces_sample_rate: float = 1.0

    api_host: str = "0.0.0.0"
    api_port: int = 8001


@lru_cache
def get_settings() -> Settings:
    return Settings()
