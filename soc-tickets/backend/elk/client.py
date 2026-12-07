"""Sentry-based monitoring — replaces ELK client. Same public interface."""
import sentry_sdk
import structlog
from typing import Any, Optional

log = structlog.get_logger(__name__)

_HIGH_SEVERITY = {"CRITICAL", "HIGH"}


async def index_ticket_event(event_type: str, data: dict[str, Any]) -> None:
    severity = data.get("severity", "INFO")
    ticket_id = data.get("ticket_id", "")

    sentry_sdk.add_breadcrumb(
        category="ticket",
        message=f"{event_type}: {ticket_id}",
        data=data,
        level="info",
    )

    if severity in _HIGH_SEVERITY:
        with sentry_sdk.new_scope() as scope:
            scope.set_tag("ticket_id", ticket_id)
            scope.set_tag("severity", severity)
            scope.set_tag("category", data.get("category", ""))
            scope.set_context("ticket", data)
            sentry_sdk.capture_event({
                "message": f"[{severity}] {event_type}: {ticket_id}",
                "level": "error" if severity == "CRITICAL" else "warning",
            })

    log.info("ticket_event", event_type=event_type, ticket_id=ticket_id, severity=severity)


async def index_audit_event(
    action: str, entity_type: str, user_id: Optional[int], metadata: dict
) -> None:
    sentry_sdk.add_breadcrumb(
        category="audit",
        message=f"{action} {entity_type}",
        data={"user_id": user_id, **metadata},
        level="info",
    )


async def check_elk_health() -> bool:
    return True
