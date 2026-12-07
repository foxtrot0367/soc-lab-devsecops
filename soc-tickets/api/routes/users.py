from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlmodel import SQLModel, select
from sqlmodel.ext.asyncio.session import AsyncSession

from api.deps import require_admin
from backend.database import get_session
from backend.models import User, UserCreate, UserRead, UserRole
from backend.security import hash_password

router = APIRouter(prefix="/users", tags=["users"], dependencies=[Depends(require_admin)])


class UserUpdate(SQLModel):
    full_name: Optional[str] = None
    role: Optional[UserRole] = None
    is_active: Optional[bool] = None


@router.get("/", response_model=list[UserRead])
async def list_users(session: AsyncSession = Depends(get_session)):
    result = await session.exec(select(User).order_by(User.id))
    return list(result.all())


@router.post("/", response_model=UserRead, status_code=status.HTTP_201_CREATED)
async def create_user(data: UserCreate, session: AsyncSession = Depends(get_session)):
    user = User(
        **data.model_dump(exclude={"password"}),
        hashed_password=hash_password(data.password),
    )
    session.add(user)
    try:
        await session.flush()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "El usuario o el correo ya existe")
    return user


@router.patch("/{user_id}", response_model=UserRead)
async def update_user(
    user_id: int,
    data: UserUpdate,
    admin: User = Depends(require_admin),
    session: AsyncSession = Depends(get_session),
):
    user = await session.get(User, user_id)
    if user is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Usuario no encontrado")

    changes = data.model_dump(exclude_none=True)
    # Evita que el último administrador se quite el acceso por accidente
    if user.id == admin.id and (changes.get("is_active") is False or
                                changes.get("role", UserRole.ADMIN) != UserRole.ADMIN):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "No puedes quitarte tu propio acceso de administrador")

    for key, value in changes.items():
        setattr(user, key, value)
    await session.flush()
    return user
