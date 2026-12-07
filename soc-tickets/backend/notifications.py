"""Outbox de notificaciones: se encola en la misma transacción y un job las entrega."""
import json
import structlog
from datetime import datetime, timedelta
from typing import Awaitable, Callable, Optional
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from .models import NotificationOutbox, Ticket, TicketStatus, utcnow

log = structlog.get_logger(__name__)

Sender = Callable[[NotificationOutbox], Awaitable[None]]

MAX_ATTEMPTS = 3
SLA_WARNING_WINDOW = timedelta(minutes=30)


async def enqueue(
    session: AsyncSession,
    event: str,
    ticket: Ticket,
    recipient_id: Optional[int] = None,
    payload: Optional[dict] = None,
) -> NotificationOutbox:
    row = NotificationOutbox(
        event=event,
        ticket_id=ticket.id,
        recipient_id=recipient_id,
        payload=json.dumps({"ticket_id": ticket.ticket_id, **(payload or {})}, default=str),
    )
    session.add(row)
    await session.flush()
    return row


async def log_sender(row: NotificationOutbox) -> None:
    log.info("notification_sent", notification_event=row.event, ticket_id=row.ticket_id,
             recipient_id=row.recipient_id, payload=row.payload)


async def deliver_pending(
    session: AsyncSession,
    sender: Sender = log_sender,
    limit: int = 50,
    now: Optional[datetime] = None,
) -> dict:
    now = now or utcnow()
    result = await session.exec(
        select(NotificationOutbox)
        .where(NotificationOutbox.status == "pending")
        .order_by(NotificationOutbox.id)
        .limit(limit)
    )
    sent = failed = 0
    for row in result.all():
        try:
            await sender(row)
        except Exception as e:
            row.attempts += 1
            if row.attempts >= MAX_ATTEMPTS:
                row.status = "failed"
                failed += 1
            log.warning("notification_delivery_failed", id=row.id, attempts=row.attempts, error=str(e))
        else:
            row.status = "sent"
            row.sent_at = now
            sent += 1
        session.add(row)
    await session.flush()
    return {"sent": sent, "failed": failed}


async def enqueue_sla_warnings(session: AsyncSession, now: Optional[datetime] = None) -> int:
    """Una advertencia por ticket activo cuyo SLA vence dentro de la ventana."""
    now = now or utcnow()
    result = await session.exec(
        select(Ticket).where(
            Ticket.sla_deadline.is_not(None),
            Ticket.sla_deadline > now,
            Ticket.sla_deadline <= now + SLA_WARNING_WINDOW,
            Ticket.status.in_([TicketStatus.OPEN, TicketStatus.IN_PROGRESS]),
        )
    )
    created = 0
    for ticket in result.all():
        existing = await session.exec(
            select(NotificationOutbox.id).where(
                NotificationOutbox.ticket_id == ticket.id,
                NotificationOutbox.event == "sla_warning",
            )
        )
        if existing.first() is not None:
            continue
        await enqueue(session, "sla_warning", ticket, recipient_id=ticket.assignee_id,
                      payload={"sla_deadline": ticket.sla_deadline})
        created += 1
    return created
