"""Login y logout de la web (sesión en cookie firmada que guarda el JWT)."""
from fasthtml.common import P, Div, Form, Img, Input, Label, Button, Main, NotStr, Script, Style
from starlette.responses import RedirectResponse

from backend.audit import AuditService
from backend.database import AsyncSessionLocal
from backend.models import AuditAction
from backend.security import authenticate_user, create_access_token, login_throttle, throttle_key
from .layout import rt


def _client_ip(req) -> str:
    return req.client.host if req.client else "unknown"


_EYE = (
    '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
    '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>'
    '<line id="eye-slash" x1="3" y1="3" x2="21" y2="21" style="display:none"/></svg>'
)

_TOGGLE_CSS = """
.login-logo { position: relative; z-index: 2; display: block; margin: 0 auto -72px; height: 160px; width: 160px;
              filter: drop-shadow(0 14px 14px rgba(0,0,0,.75)) drop-shadow(0 0 22px rgba(220,38,38,.35)); }
.login-wrap .form-card { padding-top: 88px; }
@media (max-width: 600px) { .login-logo { height: 120px; width: 120px; margin-bottom: -56px; }
                            .login-wrap .form-card { padding-top: 68px; } }
.pw-wrap { position: relative; }
.pw-wrap input { padding-right: 3rem; }
.pw-toggle { position: absolute; right: 0.25rem; top: 0; height: 44px; width: 44px; display: flex;
             align-items: center; justify-content: center; background: transparent; border: 0;
             color: #a3a3a3; cursor: pointer; border-radius: 8px; margin: 0; padding: 0; }
.pw-toggle:hover { color: #f5f5f5; }
.pw-toggle:focus-visible { outline: none; box-shadow: 0 0 0 3px #dc262666; }
"""

_TOGGLE_JS = """
(() => {
  const input = document.getElementById('password');
  const btn = document.getElementById('toggle-password');
  const slash = document.getElementById('eye-slash');
  btn.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    slash.style.display = show ? 'block' : 'none';
    btn.setAttribute('aria-pressed', String(show));
    const label = show ? 'Ocultar contraseña' : 'Mostrar contraseña';
    btn.setAttribute('aria-label', label); btn.title = label;
  });
})();
"""


def login_form(error: str = ""):
    described = {"aria_describedby": "login-error", "aria_invalid": "true"} if error else {}
    return Main(
        Div(
            Img(src="/acma-mesa-de-ayuda-logo.svg", alt="ACMA Mesa de Ayuda", cls="login-logo", width="160", height="160"),
            Form(
                P(error, id="login-error", cls="field-error", role="alert") if error else "",
                Div(
                    Label("Usuario", _for="username"),
                    Input(id="username", name="username", required=True, autofocus=True,
                          autocomplete="username", autocapitalize="none", spellcheck="false", **described),
                    cls="field",
                ),
                Div(
                    Label("Contraseña", _for="password"),
                    Div(
                        Input(id="password", name="password", type="password", required=True,
                              autocomplete="current-password", **described),
                        Button(NotStr(_EYE), type="button", id="toggle-password", cls="pw-toggle",
                               aria_label="Mostrar contraseña", aria_pressed="false", title="Mostrar contraseña"),
                        cls="pw-wrap",
                    ),
                    cls="field",
                ),
                Button("Iniciar sesión", cls="btn btn-primary", type="submit", style="width:100%;font-size:1rem;"),
                action="/login", method="post", id="login-form", cls="form-card",
            ),
            Style(_TOGGLE_CSS),
            Script(_TOGGLE_JS),
            cls="login-wrap",
        ),
    )


@rt("/login", methods=["GET"])
def login_page():
    return login_form()


@rt("/login", methods=["POST"])
async def login_submit(req, sess, username: str, password: str):
    ip = _client_ip(req)
    key = throttle_key(ip, username)
    if login_throttle.is_blocked(key):
        return login_form("Demasiados intentos fallidos. Espera unos minutos.")

    async with AsyncSessionLocal() as db:
        user = await authenticate_user(db, username, password)
        if user is None:
            login_throttle.record_failure(key)
            return login_form("Usuario o contraseña incorrectos")
        login_throttle.reset(key)
        await AuditService(db).log(
            AuditAction.LOGIN, "user", str(user.id), user_id=user.id, ip_address=ip,
        )
        await db.commit()

    token, _ = create_access_token(user.id, user.role)
    sess.clear()  # sesión nueva en cada login
    sess["token"] = token
    return RedirectResponse("/", status_code=303)


@rt("/logout", methods=["POST"])
async def logout(sess):
    sess.clear()
    return RedirectResponse("/login", status_code=303)
