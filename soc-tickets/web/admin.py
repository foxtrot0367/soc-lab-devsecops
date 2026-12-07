"""Panel de administración de usuarios (solo ADMIN): listar, crear, cambiar rol y activar/desactivar."""
from urllib.parse import quote

from fasthtml.common import (
    H2, H3, P, Div, Table, Tr, Th, Td, Span, Button, Form, Input, Select, Option, Label, Main,
)
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from sqlmodel import select
from starlette.exceptions import HTTPException
from starlette.responses import RedirectResponse

from backend.audit import AuditService
from backend.database import AsyncSessionLocal
from backend.models import AuditAction, User, UserCreate, UserRole
from backend.security import hash_password
from .layout import navbar, rt


def _admin_only(req) -> User:
    user = req.scope["user"]
    if user.role != UserRole.ADMIN:
        raise HTTPException(403, "Solo los administradores pueden gestionar usuarios")
    return user


def _redirect(msg: str = "", err: str = ""):
    query = f"?msg={quote(msg)}" if msg else (f"?err={quote(err)}" if err else "")
    return RedirectResponse(f"/admin/users{query}", status_code=303)


def _role_select(name: str, current: str = UserRole.REQUESTER.value, form: str | None = None):
    extra = {"form": form} if form else {}
    return Select(*[Option(r.value.lower(), value=r.value, selected=(r.value == current)) for r in UserRole],
                  name=name, id=f"{name}-{form}" if form else name, **extra)


@rt("/admin/users", methods=["GET"])
async def users_page(req, msg: str = "", err: str = ""):
    admin = _admin_only(req)
    async with AsyncSessionLocal() as session:
        users = (await session.exec(select(User).order_by(User.id))).all()

    rows = []
    for u in users:
        me = u.id == admin.id
        rows.append(Tr(
            Td(u.username, style="font-family:monospace;"),
            Td(u.full_name), Td(u.email, style="color:#a3a3a3;"),
            Td(Form(
                _role_select("role", u.role, form=f"r{u.id}") if not me else Span(u.role.lower(), cls="hint"),
                *([Button("Guardar", type="submit", cls="btn btn-secondary", style="margin-left:.5rem;")] if not me else []),
                action=f"/admin/users/{u.id}/role", method="post", id=f"r{u.id}",
                style="display:flex;align-items:center;margin:0;",
            )),
            Td(Span("activo" if u.is_active else "inactivo", cls="flag-on" if u.is_active else "flag-off")),
            Td(Form(
                Button("Desactivar" if u.is_active else "Activar", type="submit", cls="btn btn-secondary"),
                action=f"/admin/users/{u.id}/active", method="post", style="margin:0;",
            ) if not me else Span("(tú)", cls="hint")),
        ))

    return (
        navbar(admin),
        Main(
            Div(
                H2("Usuarios", style="margin-bottom:.25rem;"),
                *([P(msg[:200], style="color:#22c55e;")] if msg else []),
                *([P(err[:200], cls="field-error", role="alert")] if err else []),
                Table(Tr(Th("Usuario"), Th("Nombre"), Th("Correo"), Th("Rol"), Th("Estado"), Th("")), *rows),
                H3("Crear usuario", style="margin-top:2rem;"),
                Form(
                    Div(
                        Div(Label("Usuario", _for="username"),
                            Input(id="username", name="username", required=True, maxlength="64",
                                  autocomplete="off"), cls="field"),
                        Div(Label("Nombre completo", _for="full_name"),
                            Input(id="full_name", name="full_name", required=True, maxlength="128"), cls="field"),
                        cls="field-row",
                    ),
                    Div(
                        Div(Label("Correo", _for="email"),
                            Input(id="email", name="email", type="email", required=True, maxlength="128"),
                            cls="field"),
                        Div(Label("Rol", _for="role"), _role_select("role"), cls="field"),
                        cls="field-row",
                    ),
                    Div(Label("Contraseña inicial", _for="password"),
                        Input(id="password", name="password", type="password", required=True,
                              minlength="10", maxlength="72", autocomplete="new-password"),
                        P("Entre 10 y 72 caracteres.", cls="hint"), cls="field"),
                    Button("Crear usuario", type="submit", cls="btn btn-primary"),
                    action="/admin/users", method="post", cls="form-card",
                ),
                cls="container", style="max-width:1100px;",
            )
        ),
    )


@rt("/admin/users", methods=["POST"])
async def create_user_web(req, username: str, full_name: str, email: str, password: str, role: str = "REQUESTER"):
    admin = _admin_only(req)
    try:
        data = UserCreate(username=username.strip(), full_name=full_name.strip(), email=email.strip(),
                          role=UserRole(role), password=password)
    except (ValidationError, ValueError):
        return _redirect(err="Datos no válidos: la contraseña necesita entre 10 y 72 caracteres.")

    async with AsyncSessionLocal() as session:
        user = User(**data.model_dump(exclude={"password"}), hashed_password=hash_password(data.password))
        session.add(user)
        try:
            await session.flush()
        except IntegrityError:
            return _redirect(err="El usuario o el correo ya existe.")
        await AuditService(session).log(
            AuditAction.CREATE, "user", str(user.id), user_id=admin.id,
            after={"username": user.username, "role": user.role},
        )
        await session.commit()
    return _redirect(msg=f"Usuario {data.username} creado.")


async def _change(req, user_id: int, apply):
    admin = _admin_only(req)
    if user_id == admin.id:
        return _redirect(err="No puedes cambiar tu propio rol ni desactivarte.")
    async with AsyncSessionLocal() as session:
        user = await session.get(User, user_id)
        if user is None:
            return _redirect(err="Usuario no encontrado.")
        before = {"role": user.role, "is_active": user.is_active}
        apply(user)
        await AuditService(session).log(
            AuditAction.UPDATE, "user", str(user.id), user_id=admin.id,
            before=before, after={"role": user.role, "is_active": user.is_active},
        )
        await session.commit()
        return _redirect(msg=f"Usuario {user.username} actualizado.")


@rt("/admin/users/{user_id}/role", methods=["POST"])
async def change_role(req, user_id: int, role: str):
    try:
        new_role = UserRole(role)
    except ValueError:
        return _redirect(err="Rol no válido.")
    return await _change(req, user_id, lambda u: setattr(u, "role", new_role))


@rt("/admin/users/{user_id}/active", methods=["POST"])
async def toggle_active(req, user_id: int):
    return await _change(req, user_id, lambda u: setattr(u, "is_active", not u.is_active))
