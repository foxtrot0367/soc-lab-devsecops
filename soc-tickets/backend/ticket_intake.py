"""Alta de un ticket por un usuario: lo comparten la API y la web."""
import structlog
from sqlmodel.ext.asyncio.session import AsyncSession

from .bot.agent import classify_ticket
from .config import get_settings
from .feature_flags import get_flags
from .models import Severity, Ticket, TicketCategory, TicketCreate, User, UserRole
from .ticket_service import TicketService

log = structlog.get_logger(__name__)


async def intake_ticket(
    session: AsyncSession, data: TicketCreate, user: User, ip_address: str | None = None,
) -> Ticket:
    if user.role == UserRole.REQUESTER:
        # Un solicitante no fija la prioridad: lo haría para saltarse la cola (SLA de 1 h en CRITICAL)
        data = data.model_copy(update={"severity": Severity.MEDIUM, "category": TicketCategory.OTHER})

    ai_data = None
    if get_settings().openai_api_key and get_flags().is_enabled("ai_auto_classification"):
        try:
            ai_data = await classify_ticket(
                title=data.title,
                description=data.description,
                source_ip=data.source_ip,
                affected_assets=data.affected_assets,
            )
        except Exception as e:
            log.warning("ai_classification_failed", error=str(e))  # el ticket se crea igualmente

    return await TicketService(session).create_ticket(
        data, user_id=user.id, requester_id=user.id, ai_data=ai_data, ip_address=ip_address,
    )
