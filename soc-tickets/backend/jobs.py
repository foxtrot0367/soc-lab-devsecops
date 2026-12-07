"""
Trabajos SOC que ejecuta el scheduler o que dispara un webhook.
Cada función es independiente y puede ejecutarse desde cualquier trigger.
"""
import structlog
from datetime import timedelta
from sqlmodel import select
from backend.database import AsyncSessionLocal
from backend.models import Ticket, TicketStatus, Severity, utcnow
from backend.elk.client import index_ticket_event

log = structlog.get_logger(__name__)


async def check_sla_breaches() -> dict:
    """Detecta tickets que superaron su SLA deadline y los marca como ESCALATED."""
    now = utcnow()
    escalated = []

    async with AsyncSessionLocal() as session:
        # Tickets abiertos con SLA vencido
        result = await session.exec(
            select(Ticket).where(
                Ticket.sla_deadline <= now,
                Ticket.status.in_([TicketStatus.OPEN, TicketStatus.IN_PROGRESS]),
            )
        )
        tickets = list(result.all())

        for ticket in tickets:
            ticket.status = TicketStatus.ESCALATED
            ticket.updated_at = now
            session.add(ticket)
            escalated.append(ticket.ticket_id)

            await index_ticket_event("sla_breach", {
                "ticket_id": ticket.ticket_id,
                "severity":  ticket.severity,
                "sla_deadline": ticket.sla_deadline.isoformat() if ticket.sla_deadline else None,
                "minutes_overdue": int((now - ticket.sla_deadline).total_seconds() / 60),
            })
            log.warning("sla_breach_escalated", ticket_id=ticket.ticket_id,
                        severity=ticket.severity)

        await session.commit()

    result_data = {
        "job": "check_sla_breaches",
        "ran_at": now.isoformat(),
        "escalated": escalated,
        "total_escalated": len(escalated),
    }
    log.info("job_sla_check_done", **result_data)
    return result_data


async def auto_escalate_critical() -> dict:
    """Escala tickets CRITICAL que llevan más de 30 min sin asignación."""
    now = utcnow()
    threshold = now - timedelta(minutes=30)
    escalated = []

    async with AsyncSessionLocal() as session:
        result = await session.exec(
            select(Ticket).where(
                Ticket.severity == Severity.CRITICAL,
                Ticket.status == TicketStatus.OPEN,
                Ticket.assignee_id.is_(None),
                Ticket.created_at <= threshold,
            )
        )
        tickets = list(result.all())

        for ticket in tickets:
            ticket.status = TicketStatus.ESCALATED
            ticket.updated_at = now
            session.add(ticket)
            escalated.append(ticket.ticket_id)

            await index_ticket_event("auto_escalate", {
                "ticket_id": ticket.ticket_id,
                "severity": ticket.severity,
                "minutes_open_unassigned": int((now - ticket.created_at).total_seconds() / 60),
            })
            log.warning("auto_escalated_critical", ticket_id=ticket.ticket_id)

        await session.commit()

    result_data = {
        "job": "auto_escalate_critical",
        "ran_at": now.isoformat(),
        "escalated": escalated,
        "total_escalated": len(escalated),
    }
    log.info("job_auto_escalate_done", **result_data)
    return result_data


async def daily_report() -> dict:
    """Genera un resumen diario de tickets y lo indexa en Elasticsearch."""
    now = utcnow()
    since = now - timedelta(hours=24)

    async with AsyncSessionLocal() as session:
        result = await session.exec(
            select(Ticket).where(Ticket.created_at >= since)
        )
        tickets = list(result.all())

    by_severity = {}
    by_status = {}
    by_category = {}

    for t in tickets:
        by_severity[t.severity]  = by_severity.get(t.severity, 0) + 1
        by_status[t.status]      = by_status.get(t.status, 0) + 1
        by_category[t.category]  = by_category.get(t.category, 0) + 1

    report = {
        "job": "daily_report",
        "period": "last_24h",
        "ran_at": now.isoformat(),
        "total_new_tickets": len(tickets),
        "by_severity": by_severity,
        "by_status": by_status,
        "by_category": by_category,
    }

    await index_ticket_event("daily_report", report)
    log.info("job_daily_report_done", total=len(tickets))
    return report


async def health_check() -> dict:
    """Verifica conectividad con PostgreSQL y Elasticsearch."""
    from backend.elk.client import check_elk_health

    pg_ok = False
    async with AsyncSessionLocal() as session:
        try:
            await session.exec(select(Ticket).limit(1))
            pg_ok = True
        except Exception as e:
            log.error("health_check_pg_failed", error=str(e))

    elk_ok = await check_elk_health()

    result = {
        "job": "health_check",
        "ran_at": utcnow().isoformat(),
        "postgresql": "ok" if pg_ok else "error",
        "elasticsearch": "ok" if elk_ok else "error",
    }
    log.info("job_health_check_done", **result)
    return result


async def deliver_notifications() -> dict:
    """Encola avisos de SLA por vencer y entrega las notificaciones pendientes del outbox."""
    from backend import notifications

    async with AsyncSessionLocal() as session:
        warned = await notifications.enqueue_sla_warnings(session)
        delivered = await notifications.deliver_pending(session)
        await session.commit()

    result = {
        "job": "deliver_notifications",
        "ran_at": utcnow().isoformat(),
        "sla_warnings_enqueued": warned,
        **delivered,
    }
    log.info("job_deliver_notifications_done", **result)
    return result


# Registro de trabajos disponibles
JOB_REGISTRY = {
    "sla_check":         check_sla_breaches,
    "auto_escalate":     auto_escalate_critical,
    "daily_report":      daily_report,
    "health_check":      health_check,
    "deliver_notifications": deliver_notifications,
}
