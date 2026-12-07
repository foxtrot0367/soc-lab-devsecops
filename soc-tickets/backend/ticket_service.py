import json
import structlog
from datetime import datetime, timedelta
from typing import Optional
from typing import Callable
from sqlalchemy import or_, update
from sqlmodel import select, desc, func
from sqlmodel.ext.asyncio.session import AsyncSession

from .models import (
    Ticket, TicketCreate, TicketUpdate, TicketStatus, TicketCategory, Severity,
    TicketComment, CommentCreate, AuditAction, User, UserRole, Role, utcnow,
)
from . import notifications
from .audit import AuditService
from .workflow import (
    AlreadyAssigned, InvalidAssignee, InvalidTransition, PermissionDenied,
    normalize_role, validate_transition,
)
from .feature_flags import get_flags
from .elk.client import index_ticket_event

log = structlog.get_logger(__name__)

SLA_HOURS = {
    Severity.CRITICAL: 1,
    Severity.HIGH: 4,
    Severity.MEDIUM: 24,
    Severity.LOW: 72,
    Severity.INFO: 168,
}


INACTIVE_STATUSES = (TicketStatus.RESOLVED, TicketStatus.CLOSED, TicketStatus.FALSE_POSITIVE)


class TicketService:
    def __init__(self, session: AsyncSession, clock: Callable[[], datetime] = utcnow):
        self.session = session
        self.clock = clock
        self.audit = AuditService(session)
        self.flags = get_flags()

    async def create_ticket(
        self,
        data: TicketCreate,
        user_id: Optional[int] = None,
        ai_data: Optional[dict] = None,
        ip_address: Optional[str] = None,
        requester_id: Optional[int] = None,
    ) -> Ticket:
        sla_hours = SLA_HOURS.get(data.severity, 24)
        ticket = Ticket(
            **data.model_dump(),
            requester_id=requester_id,
            sla_deadline=self.clock() + timedelta(hours=sla_hours),
        )

        if ai_data and self.flags.is_enabled("ai_auto_classification", user_id):
            ticket.severity = ai_data.get("severity", data.severity)
            ticket.category = ai_data.get("category", data.category)
            ticket.ai_summary = ai_data.get("summary")
            ticket.ai_suggested_actions = json.dumps(ai_data.get("suggested_actions", []))
            ticket.ai_confidence = ai_data.get("confidence")

        self.session.add(ticket)
        await self.session.flush()

        await self.audit.log(
            AuditAction.CREATE, "ticket", ticket.ticket_id,
            user_id=user_id, ticket_id=ticket.id, ip_address=ip_address,
            after={"ticket_id": ticket.ticket_id, "severity": ticket.severity, "status": ticket.status},
        )

        if self.flags.is_enabled("sentry_monitoring"):
            await index_ticket_event("ticket_created", {
                "ticket_id": ticket.ticket_id,
                "severity": ticket.severity,
                "category": ticket.category,
                "status": ticket.status,
                "source_ip": ticket.source_ip,
            })

        log.info("ticket_created", ticket_id=ticket.ticket_id, severity=ticket.severity)
        return ticket

    async def update_ticket(
        self,
        ticket_id: str,
        data: TicketUpdate,
        user_id: Optional[int] = None,
        ip_address: Optional[str] = None,
        role: Optional[Role | str] = None,
    ) -> Optional[Ticket]:
        ticket = await self._get_by_ticket_id(ticket_id)
        if not ticket:
            return None

        before = {
            "status": ticket.status,
            "severity": ticket.severity,
            "assignee_id": ticket.assignee_id,
        }

        now = self.clock()
        old_status = ticket.status
        workflow_on = self.flags.is_enabled("helpdesk_workflow")
        transitioning = data.status is not None and data.status != old_status
        update_data = data.model_dump(exclude_none=True)

        if workflow_on:
            if normalize_role(role) == Role.REQUESTER and set(update_data) - {"status"}:
                raise PermissionDenied("El solicitante solo puede cambiar el estado")
            if transitioning:
                validate_transition(old_status, data.status, role)

        for key, value in update_data.items():
            setattr(ticket, key, value)

        ticket.updated_at = now

        if workflow_on and transitioning:
            self._apply_status_effects(ticket, old_status, now)
        elif data.status in (TicketStatus.RESOLVED, TicketStatus.CLOSED):
            ticket.resolved_at = now

        await self.session.flush()

        if data.status == TicketStatus.ESCALATED:
            action = AuditAction.ESCALATE
        elif workflow_on and transitioning:
            action = AuditAction.TRANSITION
        else:
            action = AuditAction.UPDATE
        await self.audit.log(
            action, "ticket", ticket_id,
            user_id=user_id, ticket_id=ticket.id,
            before=before,
            after={"status": ticket.status, "severity": ticket.severity},
            ip_address=ip_address,
        )

        if workflow_on and transitioning and ticket.status == TicketStatus.RESOLVED:
            await notifications.enqueue(
                self.session, "ticket_resolved", ticket,
                payload={"previous_status": old_status},
            )

        if self.flags.is_enabled("sentry_monitoring"):
            await index_ticket_event("ticket_updated", {
                "ticket_id": ticket.ticket_id,
                "new_status": ticket.status,
                "new_severity": ticket.severity,
                "resolution_hours": (
                    (ticket.resolved_at - ticket.created_at).total_seconds() / 3600
                    if ticket.resolved_at else None
                ),
            })

        return ticket

    async def add_comment(
        self,
        ticket_id: str,
        data: CommentCreate,
        user_id: Optional[int] = None,
        role: Optional[Role | str] = None,
    ) -> Optional[TicketComment]:
        ticket = await self._get_by_ticket_id(ticket_id)
        if not ticket:
            return None

        is_requester = normalize_role(role) == Role.REQUESTER
        if data.is_internal and is_requester:
            raise PermissionDenied("El solicitante no puede crear comentarios internos")

        comment = TicketComment(
            ticket_id=ticket.id,
            author_id=user_id,
            content=data.content,
            is_ai_generated=data.is_ai_generated,
            is_internal=data.is_internal,
        )
        self.session.add(comment)

        if self.flags.is_enabled("helpdesk_workflow") and not data.is_internal:
            is_agent_reply = not is_requester and not data.is_ai_generated
            if is_agent_reply and ticket.first_response_at is None:
                ticket.first_response_at = self.clock()
                self.session.add(ticket)
            await notifications.enqueue(
                self.session, "comment_public", ticket,
                payload={"comment_by_requester": is_requester},
            )
        await self.session.flush()

        await self.audit.log(
            AuditAction.COMMENT, "ticket", ticket_id,
            user_id=user_id, ticket_id=ticket.id,
            metadata={"comment_id": comment.id, "is_ai": data.is_ai_generated,
                      "is_internal": data.is_internal},
        )
        return comment

    async def list_comments(
        self, ticket_id: str, role: Optional[Role | str] = None,
    ) -> Optional[list[TicketComment]]:
        ticket = await self._get_by_ticket_id(ticket_id)
        if not ticket:
            return None
        stmt = select(TicketComment).where(TicketComment.ticket_id == ticket.id)
        if normalize_role(role) == Role.REQUESTER:
            stmt = stmt.where(TicketComment.is_internal.is_(False))
        result = await self.session.exec(stmt.order_by(TicketComment.created_at, TicketComment.id))
        return list(result.all())

    async def claim(
        self,
        ticket_id: str,
        user_id: Optional[int],
        role: Optional[Role | str] = None,
        ip_address: Optional[str] = None,
    ) -> Optional[Ticket]:
        """Toma un ticket sin asignar. UPDATE condicional: solo uno gana la carrera."""
        if user_id is None:
            raise PermissionDenied("Tomar un ticket requiere un usuario identificado")
        ticket = await self._claimable(ticket_id, role)
        if not ticket:
            return None

        result = await self.session.exec(
            update(Ticket)
            .where(Ticket.id == ticket.id, Ticket.assignee_id.is_(None))
            .values(assignee_id=user_id)
        )
        if result.rowcount == 0:
            raise AlreadyAssigned(f"{ticket_id} ya tiene responsable")
        await self.session.refresh(ticket)
        return await self._after_assign(ticket, None, user_id, AuditAction.CLAIM, ip_address)

    async def assign(
        self,
        ticket_id: str,
        assignee_id: int,
        by_user_id: Optional[int] = None,
        role: Optional[Role | str] = None,
        ip_address: Optional[str] = None,
    ) -> Optional[Ticket]:
        """Asigna o reasigna; solo agentes y administradores."""
        ticket = await self._claimable(ticket_id, role)
        if not ticket:
            return None
        await self._require_assignable(assignee_id)
        previous = ticket.assignee_id
        ticket.assignee_id = assignee_id
        return await self._after_assign(ticket, previous, by_user_id, AuditAction.ASSIGN, ip_address)

    async def _require_assignable(self, user_id: int) -> None:
        user = await self.session.get(User, user_id)
        if user is None or not user.is_active or user.role == UserRole.REQUESTER:
            raise InvalidAssignee(f"El usuario {user_id} no puede atender tickets")

    async def _claimable(self, ticket_id: str, role: Optional[Role | str]) -> Optional[Ticket]:
        if normalize_role(role) == Role.REQUESTER:
            raise PermissionDenied("Solo agentes pueden asignar tickets")
        ticket = await self._get_by_ticket_id(ticket_id)
        if ticket and ticket.status in INACTIVE_STATUSES:
            raise InvalidTransition(f"{ticket_id} está {ticket.status.value} y no se puede asignar")
        return ticket

    async def _after_assign(
        self,
        ticket: Ticket,
        previous_assignee: Optional[int],
        by_user_id: Optional[int],
        action: AuditAction,
        ip_address: Optional[str],
    ) -> Ticket:
        now = self.clock()
        old_status = ticket.status
        ticket.updated_at = now
        if ticket.status == TicketStatus.OPEN:
            ticket.status = TicketStatus.IN_PROGRESS
        self.session.add(ticket)
        await self.session.flush()

        await self.audit.log(
            action, "ticket", ticket.ticket_id,
            user_id=by_user_id, ticket_id=ticket.id, ip_address=ip_address,
            before={"assignee_id": previous_assignee, "status": old_status},
            after={"assignee_id": ticket.assignee_id, "status": ticket.status},
        )
        if self.flags.is_enabled("helpdesk_workflow"):
            await notifications.enqueue(
                self.session, "ticket_assigned", ticket, recipient_id=ticket.assignee_id,
            )
        return ticket

    def _apply_status_effects(
        self, ticket: Ticket, old_status: TicketStatus, now: datetime,
    ) -> None:
        """Pausa/reanuda el SLA y mantiene resolved_at según la transición."""
        new_status = ticket.status
        if new_status == TicketStatus.PENDING:
            ticket.sla_paused_at = now
        elif old_status == TicketStatus.PENDING and ticket.sla_paused_at:
            paused = now - ticket.sla_paused_at
            if ticket.sla_deadline:
                ticket.sla_deadline += paused
            ticket.sla_paused_total_s += int(paused.total_seconds())
            ticket.sla_paused_at = None

        if new_status == TicketStatus.RESOLVED:
            ticket.resolved_at = now
        elif new_status == TicketStatus.CLOSED and ticket.resolved_at is None:
            ticket.resolved_at = now
        elif new_status == TicketStatus.IN_PROGRESS and old_status in (
            TicketStatus.RESOLVED, TicketStatus.FALSE_POSITIVE,
        ):
            ticket.resolved_at = None

    async def list_tickets(
        self,
        status: Optional[TicketStatus] = None,
        severity: Optional[Severity] = None,
        assignee_id: Optional[int] = None,
        requester_id: Optional[int] = None,
        unassigned: bool = False,
        active_only: bool = False,
        limit: int = 50,
        offset: int = 0,
        category: Optional[TicketCategory] = None,
        q: Optional[str] = None,
    ) -> list[Ticket]:
        stmt = self._apply_filters(
            select(Ticket), status=status, severity=severity, assignee_id=assignee_id,
            requester_id=requester_id, unassigned=unassigned, active_only=active_only,
            category=category, q=q,
        )
        # created_at puede repetirse: el id desempata para que las páginas no se solapen
        stmt = stmt.order_by(desc(Ticket.created_at), desc(Ticket.id)).limit(limit).offset(offset)
        result = await self.session.exec(stmt)
        return list(result.all())

    async def count_tickets(self, **filters) -> int:
        """Total de tickets que cumplen los mismos filtros que `list_tickets` (sin paginar)."""
        stmt = self._apply_filters(select(func.count(Ticket.id)), **filters)
        return (await self.session.exec(stmt)).one()

    @staticmethod
    def _apply_filters(
        stmt, *, status=None, severity=None, assignee_id=None, requester_id=None,
        unassigned=False, active_only=False, category=None, q=None,
    ):
        if status:
            stmt = stmt.where(Ticket.status == status)
        if severity:
            stmt = stmt.where(Ticket.severity == severity)
        if category:
            stmt = stmt.where(Ticket.category == category)
        if assignee_id:
            stmt = stmt.where(Ticket.assignee_id == assignee_id)
        if requester_id:
            stmt = stmt.where(Ticket.requester_id == requester_id)
        if unassigned:
            stmt = stmt.where(Ticket.assignee_id.is_(None))
        if active_only:
            stmt = stmt.where(Ticket.status.notin_(INACTIVE_STATUSES))
        if q and q.strip():
            # Los comodines de LIKE que escriba el usuario se tratan como texto literal
            term = q.strip()[:100].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            like = f"%{term}%"
            stmt = stmt.where(or_(
                Ticket.title.ilike(like, escape="\\"),
                Ticket.description.ilike(like, escape="\\"),
                Ticket.ticket_id.ilike(like, escape="\\"),
                Ticket.source_ip.ilike(like, escape="\\"),
            ))
        return stmt

    async def get_stats(self) -> dict:
        total = await self.session.exec(select(func.count(Ticket.id)))
        open_count = await self.session.exec(
            select(func.count(Ticket.id)).where(Ticket.status == TicketStatus.OPEN)
        )
        critical = await self.session.exec(
            select(func.count(Ticket.id)).where(Ticket.severity == Severity.CRITICAL)
        )
        escalated = await self.session.exec(
            select(func.count(Ticket.id)).where(Ticket.status == TicketStatus.ESCALATED)
        )
        return {
            "total": total.one(),
            "open": open_count.one(),
            "critical": critical.one(),
            "escalated": escalated.one(),
        }

    async def get_visible_ticket(self, ticket_id: str, user: User) -> Optional[Ticket]:
        """El ticket si existe y el usuario puede verlo (un solicitante solo ve los suyos)."""
        ticket = await self._get_by_ticket_id(ticket_id)
        if ticket and user.role == UserRole.REQUESTER and ticket.requester_id != user.id:
            return None
        return ticket

    async def _get_by_ticket_id(self, ticket_id: str) -> Optional[Ticket]:
        result = await self.session.exec(
            select(Ticket).where(Ticket.ticket_id == ticket_id)
        )
        return result.first()
