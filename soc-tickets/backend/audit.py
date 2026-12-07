import json
import structlog
from typing import Optional, Any
from sqlmodel.ext.asyncio.session import AsyncSession
from .models import AuditLog, AuditAction

log = structlog.get_logger(__name__)


class AuditService:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def log(
        self,
        action: AuditAction,
        entity_type: str,
        entity_id: Optional[str] = None,
        user_id: Optional[int] = None,
        ticket_id: Optional[int] = None,
        before: Optional[Any] = None,
        after: Optional[Any] = None,
        metadata: Optional[dict] = None,
        ip_address: Optional[str] = None,
    ) -> AuditLog:
        entry = AuditLog(
            action=action,
            entity_type=entity_type,
            entity_id=str(entity_id) if entity_id else None,
            user_id=user_id,
            ticket_id=ticket_id,
            before_state=json.dumps(before, default=str) if before else None,
            after_state=json.dumps(after, default=str) if after else None,
            extra_data=json.dumps(metadata, default=str) if metadata else None,
            ip_address=ip_address,
        )
        self.session.add(entry)
        await self.session.flush()

        log.info(
            "audit",
            action=action.value,
            entity_type=entity_type,
            entity_id=entity_id,
            user_id=user_id,
            ticket_id=ticket_id,
        )
        return entry
