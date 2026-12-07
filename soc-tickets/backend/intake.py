"""Entrada de tickets desde canales externos (webhook, formulario web, email)."""
import re
import structlog
from email.utils import parseaddr
from typing import Optional
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from .models import (
    Ticket, TicketCreate, TicketSource, CommentCreate, Severity, TicketCategory, Role,
)
from .ticket_service import TicketService

log = structlog.get_logger(__name__)

_REPLY_PREFIX = re.compile(r"^\s*((re|fwd?|rv)\s*:\s*)+", re.IGNORECASE)
_TICKET_REF = re.compile(r"\[(SOC-[0-9A-F]{8})\]")


def clean_subject(subject: str) -> str:
    """Quita prefijos Re:/Fwd: y limita el título al máximo del modelo."""
    cleaned = _REPLY_PREFIX.sub("", subject or "").strip()
    return (cleaned or "(sin asunto)")[:256]


def find_ticket_ref(subject: str) -> Optional[str]:
    """Extrae '[SOC-XXXXXXXX]' del asunto, si el remitente respondió a un ticket."""
    match = _TICKET_REF.search(subject or "")
    return match.group(1) if match else None


def parse_inbound_email(payload: dict) -> dict:
    """Normaliza el JSON de un proveedor de email entrante."""
    name, address = parseaddr(payload.get("from", ""))
    subject = payload.get("subject", "")
    return {
        "sender_name": name or address,
        "sender_email": address,
        "subject": subject,
        "title": clean_subject(subject),
        "body": (payload.get("text") or "").strip(),
        "message_id": (payload.get("message_id") or "").strip() or None,
        "in_reply_to": (payload.get("in_reply_to") or "").strip() or None,
        "ticket_ref": find_ticket_ref(subject),
    }


class IntakeService:
    def __init__(self, session: AsyncSession):
        self.session = session
        self.tickets = TicketService(session)

    async def find_by_external_ref(
        self, source: TicketSource, external_ref: str
    ) -> Optional[Ticket]:
        result = await self.session.exec(
            select(Ticket).where(
                Ticket.source == source, Ticket.external_ref == external_ref
            )
        )
        return result.first()

    async def ingest(
        self,
        source: TicketSource,
        title: str,
        description: str,
        external_ref: Optional[str] = None,
        severity: Severity = Severity.MEDIUM,
        category: TicketCategory = TicketCategory.OTHER,
        ai_data: Optional[dict] = None,
        ip_address: Optional[str] = None,
        **extra,
    ) -> tuple[Ticket, bool]:
        """Crea el ticket, o devuelve el existente si `external_ref` ya llegó (idempotente)."""
        if external_ref:
            existing = await self.find_by_external_ref(source, external_ref)
            if existing:
                log.info("intake_duplicate", source=source, external_ref=external_ref)
                return existing, False

        data = TicketCreate(
            title=title[:256],
            description=description,
            severity=severity,
            category=category,
            source=source,
            external_ref=external_ref,
            **extra,
        )
        ticket = await self.tickets.create_ticket(
            data, ai_data=ai_data, ip_address=ip_address
        )
        return ticket, True

    async def ingest_email(
        self, payload: dict, ai_data: Optional[dict] = None
    ) -> tuple[Ticket, str]:
        """Crea un ticket o agrega un comentario si el email responde a uno existente.

        Devuelve (ticket, accion) con accion en {'created', 'commented', 'duplicate'}.
        """
        mail = parse_inbound_email(payload)
        content = f"De: {mail['sender_name']} <{mail['sender_email']}>\n\n{mail['body']}"

        if mail["message_id"]:
            seen = await self.find_by_external_ref(TicketSource.EMAIL, mail["message_id"])
            if seen:
                return seen, "duplicate"

        parent = None
        if mail["ticket_ref"]:
            result = await self.session.exec(
                select(Ticket).where(Ticket.ticket_id == mail["ticket_ref"])
            )
            parent = result.first()
        if parent is None and mail["in_reply_to"]:
            parent = await self.find_by_external_ref(
                TicketSource.EMAIL, mail["in_reply_to"]
            )

        if parent:
            await self.tickets.add_comment(
                parent.ticket_id, CommentCreate(content=content), role=Role.REQUESTER,
            )
            return parent, "commented"

        ticket, _ = await self.ingest(
            TicketSource.EMAIL,
            title=mail["title"],
            description=content,
            external_ref=mail["message_id"],
            ai_data=ai_data,
        )
        return ticket, "created"
