from contextlib import contextmanager
from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession
from typing import Optional

from api.deps import get_current_user, get_ticket_creator, require_agent
from backend.database import get_session
from backend.models import (
    AttachmentRead, CommentCreate, CommentRead, Severity, Ticket, TicketCategory, TicketCreate, TicketRead, TicketStatus,
    TicketUpdate, User, UserRole,
)
from backend import attachments
from backend.ticket_intake import intake_ticket
from backend.ticket_service import TicketService
from backend.workflow import InvalidAssignee, PermissionDenied, WorkflowError

router = APIRouter(prefix="/tickets", tags=["tickets"])


def _client_ip(request: Request) -> str:
    # X-Forwarded-For lo controla el cliente: no se usa mientras no haya un proxy de confianza
    return request.client.host if request.client else "unknown"


async def get_accessible_ticket(ticket_id: str, user: User, session: AsyncSession) -> Ticket:
    """Devuelve el ticket si el usuario puede verlo; si no, 404 (no revela que existe)."""
    ticket = await TicketService(session).get_visible_ticket(ticket_id, user)
    if ticket is None:
        raise HTTPException(404, f"Ticket {ticket_id} not found")
    return ticket


@contextmanager
def _domain_errors():
    """Traduce errores del workflow: permisos -> 403, resto (transición, carrera) -> 409."""
    try:
        yield
    except PermissionDenied as e:
        raise HTTPException(403, str(e))
    except InvalidAssignee as e:
        raise HTTPException(422, str(e))
    except WorkflowError as e:
        raise HTTPException(409, str(e))


class AssignBody(BaseModel):
    assignee_id: int


@router.get("/", response_model=list[TicketRead])
async def list_tickets(
    response: Response,
    status: Optional[TicketStatus] = None,
    severity: Optional[Severity] = None,
    category: Optional[TicketCategory] = None,
    q: Optional[str] = Query(None, max_length=100),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    svc = TicketService(session)
    filters = dict(
        status=status, severity=severity, category=category, q=q,
        requester_id=user.id if user.role == UserRole.REQUESTER else None,
    )
    response.headers["X-Total-Count"] = str(await svc.count_tickets(**filters))
    return await svc.list_tickets(limit=limit, offset=offset, **filters)


@router.post("/", response_model=TicketRead, status_code=201)
async def create_ticket(
    data: TicketCreate,
    request: Request,
    user: User = Depends(get_ticket_creator),
    session: AsyncSession = Depends(get_session),
):
    return await intake_ticket(session, data, user, ip_address=_client_ip(request))


@router.get("/stats/summary")
async def get_stats(
    _: User = Depends(require_agent),
    session: AsyncSession = Depends(get_session),
):
    svc = TicketService(session)
    return await svc.get_stats()


@router.get("/queue", response_model=list[TicketRead])
async def queue(
    mine: bool = False,
    unassigned: bool = True,
    limit: int = Query(50, le=200),
    offset: int = 0,
    agent: User = Depends(require_agent),
    session: AsyncSession = Depends(get_session),
):
    """Cola de trabajo del agente: tickets activos; `mine` gana sobre `unassigned`."""
    svc = TicketService(session)
    return await svc.list_tickets(
        assignee_id=agent.id if mine else None,
        unassigned=unassigned and not mine,
        active_only=True,
        limit=limit,
        offset=offset,
    )


@router.get("/{ticket_id}", response_model=TicketRead)
async def get_ticket(
    ticket_id: str,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    return await get_accessible_ticket(ticket_id, user, session)


@router.patch("/{ticket_id}", response_model=TicketRead)
async def update_ticket(
    ticket_id: str,
    data: TicketUpdate,
    request: Request,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    # Un solicitante solo llega aquí para sus propios tickets; el flujo limita qué puede cambiar
    await get_accessible_ticket(ticket_id, user, session)
    svc = TicketService(session)
    with _domain_errors():
        ticket = await svc.update_ticket(
            ticket_id, data, user_id=user.id, role=user.role, ip_address=_client_ip(request),
        )
    if not ticket:
        raise HTTPException(404, f"Ticket {ticket_id} not found")
    return ticket


@router.post("/{ticket_id}/comments")
async def add_comment(
    ticket_id: str,
    data: CommentCreate,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    await get_accessible_ticket(ticket_id, user, session)
    data.is_ai_generated = False  # los comentarios de IA los crea el sistema, no el cliente
    svc = TicketService(session)
    with _domain_errors():
        comment = await svc.add_comment(ticket_id, data, user_id=user.id, role=user.role)
    if not comment:
        raise HTTPException(404, f"Ticket {ticket_id} not found")
    return {"id": comment.id, "content": comment.content, "created_at": comment.created_at,
            "is_internal": comment.is_internal}


@router.get("/{ticket_id}/comments", response_model=list[CommentRead])
async def list_comments(
    ticket_id: str,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    await get_accessible_ticket(ticket_id, user, session)
    comments = await TicketService(session).list_comments(ticket_id, role=user.role)
    if comments is None:
        raise HTTPException(404, f"Ticket {ticket_id} not found")
    return comments


@router.post("/{ticket_id}/claim", response_model=TicketRead)
async def claim_ticket(
    ticket_id: str,
    request: Request,
    agent: User = Depends(require_agent),
    session: AsyncSession = Depends(get_session),
):
    svc = TicketService(session)
    with _domain_errors():
        ticket = await svc.claim(ticket_id, agent.id, role=agent.role, ip_address=_client_ip(request))
    if not ticket:
        raise HTTPException(404, f"Ticket {ticket_id} not found")
    return ticket


@router.post("/{ticket_id}/assign", response_model=TicketRead)
async def assign_ticket(
    ticket_id: str,
    body: AssignBody,
    request: Request,
    agent: User = Depends(require_agent),
    session: AsyncSession = Depends(get_session),
):
    svc = TicketService(session)
    with _domain_errors():
        ticket = await svc.assign(ticket_id, body.assignee_id, by_user_id=agent.id,
                                  role=agent.role, ip_address=_client_ip(request))
    if not ticket:
        raise HTTPException(404, f"Ticket {ticket_id} not found")
    return ticket


async def _upload_chunks(upload: UploadFile):
    while chunk := await upload.read(64 * 1024):
        yield chunk


@router.post("/{ticket_id}/attachments", response_model=AttachmentRead, status_code=201)
async def upload_attachment(
    ticket_id: str,
    request: Request,
    file: UploadFile = File(...),
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    ticket = await get_accessible_ticket(ticket_id, user, session)
    try:
        return await attachments.save_attachment(
            session, ticket, user, file.filename or "", _upload_chunks(file), ip_address=_client_ip(request),
        )
    except attachments.AttachmentError as e:
        raise HTTPException(413 if "máximo de" in str(e) and "MB" in str(e) else 422, str(e))


@router.get("/{ticket_id}/attachments", response_model=list[AttachmentRead])
async def list_ticket_attachments(
    ticket_id: str,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    ticket = await get_accessible_ticket(ticket_id, user, session)
    return await attachments.list_attachments(session, ticket)


@router.get("/{ticket_id}/attachments/{attachment_id}")
async def download_attachment(
    ticket_id: str,
    attachment_id: int,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
):
    ticket = await get_accessible_ticket(ticket_id, user, session)
    attachment = await attachments.get_attachment(session, ticket, attachment_id)
    path = attachments.file_path(attachment) if attachment else None
    if path is None:
        raise HTTPException(404, "Adjunto no encontrado")
    return FileResponse(path, media_type=attachment.content_type, headers=attachments.download_headers(attachment))


@router.post("/{ticket_id}/chat")
async def chat_with_ai(
    ticket_id: str,
    body: dict,
    _: User = Depends(require_agent),
    session: AsyncSession = Depends(get_session),
):
    # SOC-AI no está disponible en esta versión: solo analistas humanos.
    raise HTTPException(503, "SOC-AI no está disponible en esta versión")
