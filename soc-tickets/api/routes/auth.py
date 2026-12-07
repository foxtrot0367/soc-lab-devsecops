import structlog
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel.ext.asyncio.session import AsyncSession

from api.deps import get_current_user
from backend.audit import AuditService
from backend.database import get_session
from backend.models import AuditAction, User, UserRead
from backend.security import (
    authenticate_user, create_access_token, login_throttle, throttle_key,
)

router = APIRouter(prefix="/auth", tags=["auth"])
log = structlog.get_logger(__name__)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@router.post("/login")
async def login(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    session: AsyncSession = Depends(get_session),
):
    key = throttle_key(_client_ip(request), form.username)
    if login_throttle.is_blocked(key):
        raise HTTPException(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Demasiados intentos fallidos. Espera unos minutos.",
            headers={"Retry-After": str(login_throttle.window_seconds)},
        )

    user = await authenticate_user(session, form.username, form.password)
    if user is None:
        login_throttle.record_failure(key)
        log.warning("login_failed", username=form.username, ip=_client_ip(request))
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Usuario o contraseña incorrectos",
            headers={"WWW-Authenticate": "Bearer"},
        )
    login_throttle.reset(key)

    token, expires_in = create_access_token(user.id, user.role)
    await AuditService(session).log(
        AuditAction.LOGIN, "user", str(user.id), user_id=user.id, ip_address=_client_ip(request),
    )
    return {"access_token": token, "token_type": "bearer", "expires_in": expires_in}


@router.get("/me", response_model=UserRead)
async def me(user: User = Depends(get_current_user)):
    return user
