"""Dependencias de autenticación y autorización para las rutas."""
import hmac

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from backend.config import get_settings
from backend.database import get_session
from backend.models import User, UserRole
from backend.security import MIN_JWT_SECRET_LENGTH, decode_access_token

# La API se monta bajo /api, así que el login real es /api/auth/login
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")

_optional_bearer = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)

_UNAUTHORIZED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Credenciales inválidas o sesión expirada",
    headers={"WWW-Authenticate": "Bearer"},
)


async def get_current_user(
    token: str = Depends(oauth2_scheme),
    session: AsyncSession = Depends(get_session),
) -> User:
    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, ValueError):
        raise _UNAUTHORIZED

    user = await session.get(User, user_id)
    # El rol se lee de la base y no del token: un cambio de rol o una baja aplican al instante
    if user is None or not user.is_active:
        raise _UNAUTHORIZED
    return user


async def get_ticket_creator(
    token: str | None = Depends(_optional_bearer),
    session: AsyncSession = Depends(get_session),
) -> User:
    """Quien crea el ticket: el usuario `sistema` con SYSTEM_TOKEN, o cualquier usuario con su JWT.

    El token del sistema solo se acepta en las rutas que usan esta dependencia.
    """
    settings = get_settings()
    system_token = settings.system_token
    if (
        token
        and len(system_token) >= MIN_JWT_SECRET_LENGTH
        and hmac.compare_digest(token.encode(), system_token.encode())
    ):
        result = await session.exec(select(User).where(User.username == settings.system_username))
        user = result.first()
        if user is None or not user.is_active:
            raise _UNAUTHORIZED
        return user
    if token is None:
        raise _UNAUTHORIZED
    return await get_current_user(token=token, session=session)


def require_roles(*roles: UserRole):
    """Dependencia que exige que el usuario tenga alguno de los roles indicados."""
    async def checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "No tienes permiso para esta acción")
        return user

    return checker


require_agent = require_roles(UserRole.AGENT, UserRole.ADMIN)
require_admin = require_roles(UserRole.ADMIN)
