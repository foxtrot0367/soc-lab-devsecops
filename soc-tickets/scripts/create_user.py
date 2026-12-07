"""Crea un usuario desde la terminal (necesario para el primer administrador).

Uso:
    python scripts/create_user.py --username admin --email admin@example.com \
        --full-name "Admin" --role ADMIN

La contraseña se pide por teclado, o se toma de la variable CREATE_USER_PASSWORD.
"""
import argparse
import asyncio
import getpass
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from sqlalchemy.exc import IntegrityError

from backend.database import AsyncSessionLocal, init_db
from backend.models import User, UserCreate, UserRole
from backend.security import hash_password


def read_password() -> str:
    password = os.environ.get("CREATE_USER_PASSWORD")
    if password:
        return password
    password = getpass.getpass("Contraseña: ")
    if password != getpass.getpass("Repite la contraseña: "):
        sys.exit("Las contraseñas no coinciden")
    return password


async def main(args: argparse.Namespace) -> None:
    # Valida longitud mínima y máxima con las mismas reglas que la API
    data = UserCreate(
        username=args.username,
        email=args.email,
        full_name=args.full_name,
        role=UserRole(args.role),
        password=read_password(),
    )
    await init_db()
    async with AsyncSessionLocal() as session:
        session.add(User(
            **data.model_dump(exclude={"password"}),
            hashed_password=hash_password(data.password),
        ))
        try:
            await session.commit()
        except IntegrityError:
            sys.exit(f"El usuario '{args.username}' o el correo '{args.email}' ya existe")
    print(f"Usuario '{args.username}' creado con rol {args.role}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--username", required=True)
    parser.add_argument("--email", required=True)
    parser.add_argument("--full-name", required=True)
    parser.add_argument("--role", choices=[r.value for r in UserRole], default=UserRole.REQUESTER.value)
    asyncio.run(main(parser.parse_args()))
