"""App FastHTML compartida: estilos globales, `rt` y barra de navegación."""
import hashlib

import jwt
from fasthtml.common import (
    fast_app, Beforeware, Div, A, Style, Link, Header, Form, Button, Span,
)
from starlette.responses import RedirectResponse

from backend.config import get_settings
from backend.database import AsyncSessionLocal
from backend.models import User, UserRole
from backend.security import decode_access_token, require_jwt_secret

settings = get_settings()

# ─── Sesión y autenticación ───────────────────────────────────────────────────

# Rutas que se pueden ver sin sesión
PUBLIC_PATHS = [r"/login", r"/favicon\.ico", r"/static/.*", r".*\.(css|js|png|ico|svg)"]


def _session_secret() -> str:
    """Clave para firmar la cookie de sesión, derivada del secreto JWT pero distinta de él."""
    return hashlib.sha256(b"web-session:" + require_jwt_secret().encode()).hexdigest()


async def auth_check(req, sess):
    """Beforeware: exige una sesión válida y deja el usuario en `req.scope["user"]`."""
    user = None
    token = sess.get("token")
    if token:
        try:
            payload = decode_access_token(token)
            async with AsyncSessionLocal() as db:
                user = await db.get(User, int(payload["sub"]))
        except (jwt.PyJWTError, ValueError, KeyError):
            user = None
    if user is None or not user.is_active:
        sess.clear()
        return RedirectResponse("/login", status_code=303)
    req.scope["user"] = user


def is_agent(user: User) -> bool:
    return user.role in (UserRole.AGENT, UserRole.ADMIN)


# ─── FastHTML App ─────────────────────────────────────────────────────────────

fh_app, rt = fast_app(
    before=Beforeware(auth_check, skip=PUBLIC_PATHS),
    secret_key=_session_secret(),
    session_cookie="soc_session",
    same_site="lax",  # la cookie no viaja en POST de otros sitios: protege los formularios de CSRF
    sess_https_only=settings.cookie_secure,
    max_age=settings.jwt_expire_minutes * 60,
    hdrs=(
        Link(rel="stylesheet", href="https://cdn.jsdelivr.net/npm/@picocss/pico@2/css/pico.min.css"),
        Style("""
            :root { --primary: #dc2626; --pico-primary-underline: #dc262680; }
            body { background: #0a0a0a; color: #f5f5f5; margin: 0; }
            .navbar { background: #171717; padding: 1rem 2rem;
                      border-bottom: 2px solid var(--primary);
                      display: flex; justify-content: space-between; align-items: center; }
            .brand { color: var(--primary); font-weight: 700; font-size: 1.4rem; text-decoration: none; }
            .nav-links a { color: #f5f5f5; margin: 0 1rem; text-decoration: none; font-size: 0.95rem; }
            .nav-links a:hover { color: var(--primary); }
            .container { max-width: 1400px; margin: 0 auto; padding: 2rem 1.5rem; }
            .stats-grid { display: grid; grid-template-columns: repeat(4,1fr); gap: 1rem; margin: 1.5rem 0; }
            .stat-card { background: #171717; border-radius: 8px; padding: 1.5rem;
                         text-align: center; border-left: 4px solid var(--primary); }
            .stat-number { font-size: 2.5rem; font-weight: 700; color: var(--primary); }
            .stat-label  { color: #a3a3a3; font-size: 0.9rem; margin-top: 0.25rem; }
            .severity-CRITICAL { color: #ef4444; font-weight: 700; }
            .severity-HIGH     { color: #f97316; font-weight: 600; }
            .severity-MEDIUM   { color: #eab308; }
            .severity-LOW      { color: #22c55e; }
            .severity-INFO     { color: #a3a3a3; }
            .status-badge { padding: 3px 10px; border-radius: 999px; font-size: 0.78rem; font-weight: 700; }
            .status-OPEN         { background: #b91c1c; color: #fff; }
            .status-IN_PROGRESS  { background: #ea580c; color: #fff; }
            .status-ESCALATED    { background: #dc2626; color: #fff; }
            .status-RESOLVED     { background: #16a34a; color: #fff; }
            .status-CLOSED       { background: #525252; color: #fff; }
            .status-PENDING      { background: #d97706; color: #fff; }
            .status-FALSE_POSITIVE { background: #262626; color: #a3a3a3; }
            table { width: 100%; border-collapse: collapse; }
            th { background: #171717; color: #a3a3a3; padding: 0.75rem; text-align: left;
                 font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.5px; }
            td { padding: 0.75rem; border-bottom: 1px solid #171717; font-size: 0.9rem;
                 background: transparent; }
            tr:hover td { background: #17171755; }
            .btn { display: inline-block; padding: 0.5rem 1.2rem; border-radius: 6px;
                   border: none; cursor: pointer; font-weight: 600; font-size: 0.9rem;
                   text-decoration: none; }
            .btn-primary { background: var(--primary); color: #fff; }
            .btn-secondary { background: #2e2e2e; color: #f5f5f5; }
            .btn-success { background: #16a34a; color: #fff; }
            .btn-warning { background: #d97706; color: #fff; }
            .card { background: #171717; border-radius: 10px; padding: 1.5rem; margin-bottom: 1rem; }
            .card-border-red { border-left: 4px solid #ef4444; }
            .flag-row { background: #171717; border-radius: 8px; padding: 1rem 1.25rem;
                        display: flex; justify-content: space-between; align-items: center;
                        margin-bottom: 0.5rem; }
            .flag-on  { color: #22c55e; font-weight: 700; }
            .flag-off { color: #ef4444; font-weight: 700; }
            .detail-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }
            .field-label { color: #737373; font-size: 0.8rem; text-transform: uppercase;
                           letter-spacing: 0.5px; margin-bottom: 0.25rem; }
            .field-value { color: #f5f5f5; }
            .ai-box { background: #0d2d1a; border: 1px solid #166534; border-radius: 8px; padding: 1rem; }
            .ai-title { color: #22c55e; font-weight: 700; margin-bottom: 0.5rem; }
            .action-list { list-style: none; padding: 0; margin: 0.5rem 0 0; }
            .action-list li { color: #d1fae5; padding: 0.25rem 0; }
            .action-list li::before { content: "→ "; color: #22c55e; }
            input, select, textarea {
                background: #0a0a0a !important; color: #f5f5f5 !important;
                border: 1px solid #525252 !important; border-radius: 8px; width: 100%;
                min-height: 44px; padding: 0.65rem 0.85rem; margin-bottom: 0.25rem;
                font-size: 1rem; transition: border-color .15s, box-shadow .15s;
            }
            textarea { resize: vertical; line-height: 1.5; }
            input::placeholder, textarea::placeholder { color: #737373; }
            input:hover, select:hover, textarea:hover { border-color: #737373 !important; }
            input:focus-visible, select:focus-visible, textarea:focus-visible,
            .btn:focus-visible, .back-link:focus-visible {
                outline: none; border-color: #f87171 !important;
                box-shadow: 0 0 0 3px #dc262666;
            }
            input[aria-invalid="true"], textarea[aria-invalid="true"] {
                border-color: #f87171 !important; box-shadow: 0 0 0 3px #f8717133;
            }
            label { color: #d4d4d4; font-size: 0.9rem; font-weight: 600;
                    display: block; margin-bottom: 0.35rem; }
            .req { color: #f87171; margin-left: 0.15rem; }
            .field { margin-bottom: 1.1rem; }
            .field-row { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; }
            .hint { color: #a3a3a3; font-size: 0.8rem; margin: 0.25rem 0 0; }
            .field-error { color: #fca5a5; font-size: 0.82rem; margin: 0.25rem 0 0; }
            .field-error:empty { display: none; }
            .field-error::before { content: "! "; font-weight: 700; }
            .form-card { background: #171717; border-radius: 12px; padding: 1.75rem;
                         border: 1px solid #2e2e2e; }
            .back-link { color: #a3a3a3; text-decoration: none; border-radius: 4px; }
            .back-link:hover { color: #f5f5f5; }
            .btn { min-height: 44px; transition: filter .15s, transform .1s; }
            .btn:hover:not(:disabled) { filter: brightness(1.1); }
            .btn:active:not(:disabled) { transform: translateY(1px); }
            .btn:disabled { opacity: .7; cursor: wait; }
            .spinner { display: none; width: 1em; height: 1em; margin-right: .5rem;
                       border: 2px solid #fff6; border-top-color: #fff; border-radius: 50%;
                       vertical-align: -2px; animation: spin .7s linear infinite; }
            .is-loading .spinner { display: inline-block; }
            @keyframes spin { to { transform: rotate(360deg); } }
            @media (max-width: 640px) {
                .field-row { grid-template-columns: 1fr; gap: 0; }
                .form-card { padding: 1.25rem; }
                .navbar { padding: 1rem; flex-wrap: wrap; gap: .5rem; }
            }
            @media (prefers-reduced-motion: reduce) {
                * { transition: none !important; animation-duration: 1.5s !important; }
            }
            .charts-grid { display: grid; grid-template-columns: 3fr 2fr; gap: 1rem; margin: 1.5rem 0; }
            .charts-grid .card { margin: 0; }
            .chart-title { margin: 0 0 .75rem; font-size: 1rem; color: #d4d4d4; }
            .chart { width: 100%; height: auto; display: block; }
            .chart .ax { fill: #a3a3a3; font-size: 11px; }
            .chart .val { fill: #f5f5f5; font-size: 12px; font-weight: 600; }
            .legend { display: flex; align-items: center; gap: .4rem; margin-top: .5rem;
                      color: #a3a3a3; font-size: .8rem; }
            .legend .dot { width: .7rem; height: .7rem; border-radius: 2px; margin-left: .6rem; display: inline-block; }
            .legend .dot:first-child { margin-left: 0; }
            @media (max-width: 900px) { .charts-grid { grid-template-columns: 1fr; } }
            .nav-right { display: flex; align-items: center; gap: .5rem; }
            .nav-right form { margin: 0; }
            .filter-bar { margin-bottom: .75rem; }
            .filter-grid { display: grid; grid-template-columns: 2fr 1fr 1fr 1fr; gap: 1rem; }
            .filter-bar .field { margin-bottom: .75rem; }
            @media (max-width: 900px) { .filter-grid { grid-template-columns: 1fr 1fr; } }
            .nav-user { color: #a3a3a3; font-size: 0.85rem; margin: 0 .5rem; white-space: nowrap; }
            .btn-logout { background: transparent; color: #f5f5f5; border: 1px solid #525252;
                          padding: 0.4rem 1rem; }
            .btn-logout:hover:not(:disabled) { border-color: var(--primary); color: #f87171; }
            .login-wrap { max-width: 400px; margin: 12vh auto 0; padding: 0 1rem; }
            .login-brand { color: var(--primary); font-size: 1.5rem; text-align: center; margin: 0 0 .25rem; }
            .login-sub { color: #a3a3a3; margin: 0 0 1.5rem; text-align: center; }
        """),
    )
)


def navbar(user: User):
    links = [A("Dashboard", href="/"), A("Tickets", href="/tickets")]
    if is_agent(user):
        links.append(A("Reportes", href="/reports"))
        links.append(A("Madurez NIST", href="/siem"))
    if user.role == UserRole.ADMIN:
        links.append(A("Usuarios", href="/admin/users"))
        links.append(A("Feature Flags", href="/flags"))
    return Header(
        A("SISTEMA DE TICKETS AQUICREAMOS", href="/", cls="brand"),
        Div(
            Div(*links, cls="nav-links"),
            Span(f"{user.full_name} · {user.role.lower()}", cls="nav-user"),
            Form(Button("Cerrar sesión", type="submit", cls="btn btn-logout"), action="/logout", method="post"),
            cls="nav-right",
        ),
        cls="navbar",
    )


