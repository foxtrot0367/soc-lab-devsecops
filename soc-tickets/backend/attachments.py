"""Adjuntos de tickets: validación estricta y almacenamiento en disco fuera del código web.

Política:
- lista cerrada de extensiones; el contenido debe coincidir con la extensión (primeros bytes);
- el tipo de contenido lo decide el servidor, nunca el cliente;
- el archivo se guarda con un nombre aleatorio; el nombre original solo se muestra, saneado;
- tamaño máximo y número máximo por ticket.
"""
import os
import re
import unicodedata
import uuid
from pathlib import Path
from typing import AsyncIterator, Optional
from urllib.parse import quote

from sqlmodel import func, select
from sqlmodel.ext.asyncio.session import AsyncSession

from .audit import AuditService
from .config import get_settings
from .models import AuditAction, Ticket, TicketAttachment, User

# extensión -> (tipo de contenido, comprobación de los primeros bytes)
_PNG, _JPG, _GIF, _PDF, _ZIP = b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", (b"GIF87a", b"GIF89a"), b"%PDF-", b"PK\x03\x04"
ALLOWED: dict[str, tuple[str, object]] = {
    ".png": ("image/png", _PNG),
    ".jpg": ("image/jpeg", _JPG),
    ".jpeg": ("image/jpeg", _JPG),
    ".gif": ("image/gif", _GIF),
    ".pdf": ("application/pdf", _PDF),
    ".docx": ("application/vnd.openxmlformats-officedocument.wordprocessingml.document", _ZIP),
    ".xlsx": ("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _ZIP),
    ".txt": ("text/plain", "text"),
    ".log": ("text/plain", "text"),
    ".csv": ("text/csv", "text"),
}


class AttachmentError(Exception):
    """Error de validación de un adjunto; el mensaje se puede mostrar al usuario."""


def sanitize_filename(raw: str) -> str:
    """Solo el nombre (sin ruta), sin caracteres de control ni separadores, de máximo 200 caracteres."""
    name = (raw or "").replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in unicodedata.normalize("NFC", name) if unicodedata.category(c)[0] != "C")
    name = re.sub(r'[<>:"|?*\x00]', "_", name).strip(" .")
    if len(name) > 200:
        stem, dot, ext = name.rpartition(".")
        name = (stem[: 200 - len(ext) - 1] + "." + ext) if dot else name[:200]
    return name


def _matches(head: bytes, rule) -> bool:
    if rule == "text":
        return b"\x00" not in head
    prefixes = rule if isinstance(rule, tuple) else (rule,)
    return any(head.startswith(p) for p in prefixes)


def storage_dir() -> Path:
    path = Path(get_settings().attachments_dir).resolve()
    path.mkdir(parents=True, exist_ok=True)
    return path


def _path_for(stored_name: str) -> Path:
    # stored_name lo genera el servidor (hex), pero se comprueba igual por si la base se manipula
    if not re.fullmatch(r"[0-9a-f]{32}", stored_name):
        raise AttachmentError("Nombre de archivo almacenado no válido")
    return storage_dir() / stored_name


async def save_attachment(
    session: AsyncSession, ticket: Ticket, user: User, filename: str,
    chunks: AsyncIterator[bytes], ip_address: Optional[str] = None,
) -> TicketAttachment:
    settings = get_settings()
    clean = sanitize_filename(filename)
    ext = os.path.splitext(clean)[1].lower()
    if not clean or ext not in ALLOWED:
        raise AttachmentError("Tipo de archivo no permitido. Admitidos: " + ", ".join(sorted(ALLOWED)))

    count = (await session.exec(
        select(func.count(TicketAttachment.id)).where(TicketAttachment.ticket_id == ticket.id)
    )).one()
    if count >= settings.max_attachments_per_ticket:
        raise AttachmentError(f"El ticket ya tiene el máximo de {settings.max_attachments_per_ticket} adjuntos")

    max_bytes = settings.max_attachment_mb * 1024 * 1024
    content_type, rule = ALLOWED[ext]
    stored = uuid.uuid4().hex
    path = _path_for(stored)
    size, checked = 0, False
    try:
        with open(path, "xb") as out:  # "x": falla si ya existe, nunca pisa un archivo
            async for chunk in chunks:
                if not chunk:
                    continue
                if not checked:
                    checked = True
                    if not _matches(chunk[:16], rule):
                        raise AttachmentError("El contenido del archivo no corresponde a su extensión")
                size += len(chunk)
                if size > max_bytes:
                    raise AttachmentError(f"El archivo supera el máximo de {settings.max_attachment_mb} MB")
                out.write(chunk)
        if size == 0:
            raise AttachmentError("El archivo está vacío")
    except BaseException:
        path.unlink(missing_ok=True)  # no quedan restos de una subida rechazada o interrumpida
        raise

    attachment = TicketAttachment(
        ticket_id=ticket.id, uploader_id=user.id, filename=clean, stored_name=stored,
        content_type=content_type, size=size,
    )
    session.add(attachment)
    try:
        await session.flush()
        await AuditService(session).log(
            AuditAction.UPDATE, "attachment", str(attachment.id), user_id=user.id, ticket_id=ticket.id,
            ip_address=ip_address, metadata={"filename": clean, "size": size},
        )
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return attachment


async def list_attachments(session: AsyncSession, ticket: Ticket) -> list[TicketAttachment]:
    result = await session.exec(
        select(TicketAttachment).where(TicketAttachment.ticket_id == ticket.id).order_by(TicketAttachment.id)
    )
    return list(result.all())


async def get_attachment(session: AsyncSession, ticket: Ticket, attachment_id: int) -> Optional[TicketAttachment]:
    attachment = await session.get(TicketAttachment, attachment_id)
    return attachment if attachment and attachment.ticket_id == ticket.id else None


def file_path(attachment: TicketAttachment) -> Optional[Path]:
    """Ruta del archivo en disco, o None si el nombre almacenado no es válido o el archivo no existe."""
    try:
        path = _path_for(attachment.stored_name)
    except AttachmentError:
        return None
    return path if path.is_file() else None


def content_disposition(filename: str) -> str:
    """Siempre como descarga (nunca en línea), con el nombre codificado según RFC 5987."""
    ascii_name = re.sub(r"[^A-Za-z0-9._-]", "_", filename.encode("ascii", "ignore").decode()) or "archivo"
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(filename)}"


def download_headers(attachment: TicketAttachment) -> dict[str, str]:
    return {
        "Content-Disposition": content_disposition(attachment.filename),
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "Cache-Control": "private, no-store",
    }
