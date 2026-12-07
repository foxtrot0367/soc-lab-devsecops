"""Hash de contraseñas (bcrypt) y tokens de acceso (JWT)."""
import time
from collections import defaultdict, deque
from datetime import timedelta

import bcrypt
import jwt

from .config import get_settings
from .models import utcnow

MIN_JWT_SECRET_LENGTH = 32

# Hash de una contraseña inexistente: el login lo verifica cuando el usuario no existe,
# para que el tiempo de respuesta no revele qué usuarios existen.
DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt()).decode()


class LoginThrottle:
    """Limita los intentos de login fallidos por clave (IP + usuario).

    Vive en memoria: vale para un solo proceso. Con varias réplicas hay que moverlo a Redis.
    """

    def __init__(self, max_attempts: int = 5, window_seconds: int = 300):
        self.max_attempts = max_attempts
        self.window_seconds = window_seconds
        self._failures: dict[str, deque[float]] = defaultdict(deque)

    def _recent(self, key: str) -> deque[float]:
        failures = self._failures[key]
        cutoff = time.monotonic() - self.window_seconds
        while failures and failures[0] < cutoff:
            failures.popleft()
        return failures

    def is_blocked(self, key: str) -> bool:
        return len(self._recent(key)) >= self.max_attempts

    def record_failure(self, key: str) -> None:
        self._recent(key).append(time.monotonic())

    def reset(self, key: str | None = None) -> None:
        if key is None:
            self._failures.clear()
        else:
            self._failures.pop(key, None)


login_throttle = LoginThrottle()


def throttle_key(ip: str, username: str) -> str:
    return f"{ip}|{username.lower()}"


def require_jwt_secret() -> str:
    """Devuelve el secreto JWT o falla si falta o es demasiado corto."""
    secret = get_settings().jwt_secret
    if len(secret) < MIN_JWT_SECRET_LENGTH:
        raise RuntimeError(
            f"JWT_SECRET debe definirse con al menos {MIN_JWT_SECRET_LENGTH} caracteres "
            "(por ejemplo: `openssl rand -hex 32`)."
        )
    return secret


INSECURE_SECRET_KEYS = {"", "change-me-in-production"}


def require_strong_secret_key() -> str:
    """SECRET_KEY firma y autentica los webhooks (/webhooks, /intake): no puede ser el valor público."""
    secret = get_settings().secret_key
    if secret in INSECURE_SECRET_KEYS or len(secret) < MIN_JWT_SECRET_LENGTH:
        raise RuntimeError(
            f"SECRET_KEY debe definirse con al menos {MIN_JWT_SECRET_LENGTH} caracteres y no puede ser "
            "el valor de ejemplo (por ejemplo: `openssl rand -hex 32`)."
        )
    return secret


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()


def verify_password(password: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode(), hashed.encode())
    except ValueError:  # contraseña de más de 72 bytes o hash mal formado
        return False


async def authenticate_user(session, username: str, password: str):
    """Devuelve el usuario si las credenciales son válidas y está activo; si no, None.

    Siempre verifica un hash, exista o no el usuario, para no filtrar cuáles existen.
    """
    from sqlmodel import select

    from .models import User

    user = (await session.exec(select(User).where(User.username == username))).first()
    valid = verify_password(password, user.hashed_password if user else DUMMY_HASH)
    return user if (user and valid and user.is_active) else None


def create_access_token(user_id: int, role: str) -> tuple[str, int]:
    """Devuelve (token, segundos hasta que expira)."""
    settings = get_settings()
    now = utcnow()
    expires_in = settings.jwt_expire_minutes * 60
    payload = {
        "sub": str(user_id),
        "role": str(role),
        "iat": now,
        "exp": now + timedelta(seconds=expires_in),
    }
    token = jwt.encode(payload, require_jwt_secret(), algorithm=settings.jwt_algorithm)
    return token, expires_in


def decode_access_token(token: str) -> dict:
    """Valida firma y expiración. Lanza `jwt.PyJWTError` si el token no es válido."""
    return jwt.decode(
        token,
        require_jwt_secret(),
        algorithms=[get_settings().jwt_algorithm],
        options={"require": ["sub", "exp"]},
    )
