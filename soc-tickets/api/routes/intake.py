import time
import structlog
from collections import defaultdict, deque
from typing import Optional
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError
from sqlmodel.ext.asyncio.session import AsyncSession

from backend.config import get_settings
from backend.database import get_session
from backend.feature_flags import get_flags
from backend.intake import IntakeService, parse_inbound_email
from backend.models import Severity, TicketCategory, TicketSource
from .webhooks import WEBHOOK_SECRET, _verify_signature

router = APIRouter(prefix="/intake", tags=["intake"])
log = structlog.get_logger(__name__)

FORM_LIMIT = 5          # envíos
FORM_WINDOW = 600       # por ventana de segundos, por IP
_form_hits: dict[str, deque] = defaultdict(deque)


class WebhookPayload(BaseModel):
    title: str = Field(min_length=1, max_length=256)
    description: str = Field(min_length=1, max_length=20000)
    severity: Severity = Severity.MEDIUM
    category: TicketCategory = TicketCategory.OTHER
    source_ip: Optional[str] = Field(default=None, max_length=45)
    source_host: Optional[str] = Field(default=None, max_length=255)
    affected_assets: Optional[str] = Field(default=None, max_length=2000)
    tags: Optional[str] = Field(default=None, max_length=1000)
    external_ref: Optional[str] = Field(default=None, max_length=255)


class FormPayload(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    email: str = Field(min_length=3, max_length=128, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    title: str = Field(min_length=1, max_length=256)
    description: str = Field(min_length=1, max_length=10000)
    website: Optional[str] = None  # honeypot: los humanos lo dejan vacío


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "unknown"
    forwarded = request.headers.get("X-Forwarded-For")
    # El header lo controla el cliente: solo cuenta si llega desde un proxy de confianza
    if forwarded and peer in get_settings().trusted_proxies:
        return forwarded.split(",")[0].strip()
    return peer


def _require_flag(name: str) -> None:
    if not get_flags().is_enabled(name):
        raise HTTPException(status_code=404, detail="Channel disabled")


def _require_auth(body: bytes, secret: Optional[str], signature: Optional[str]) -> None:
    if secret != WEBHOOK_SECRET and not _verify_signature(body, signature):
        raise HTTPException(status_code=401, detail="Invalid webhook signature or secret")


def _rate_limit(ip: str) -> None:
    now = time.monotonic()
    hits = _form_hits[ip]
    while hits and now - hits[0] > FORM_WINDOW:
        hits.popleft()
    if len(hits) >= FORM_LIMIT:
        raise HTTPException(status_code=429, detail="Too many requests")
    hits.append(now)


async def _classify(title: str, description: str, **kw) -> Optional[dict]:
    if not get_flags().is_enabled("ai_auto_classification"):
        return None
    try:
        from backend.bot.agent import classify_ticket
        return await classify_ticket(title=title, description=description, **kw)
    except Exception as e:
        log.warning("intake_ai_failed", error=str(e))
        return None


@router.post("/webhook", status_code=201)
async def intake_webhook(
    request: Request,
    x_webhook_signature: Optional[str] = Header(None),
    x_webhook_secret: Optional[str] = Header(None),
    session: AsyncSession = Depends(get_session),
):
    """Crea un ticket desde un sistema externo (SIEM, monitoreo, CI)."""
    _require_flag("intake_webhook")
    body = await request.body()
    _require_auth(body, x_webhook_secret, x_webhook_signature)
    try:
        p = WebhookPayload.model_validate_json(body)
    except ValidationError as e:
        raise HTTPException(status_code=422, detail=e.errors(include_url=False, include_context=False))

    ai_data = await _classify(
        p.title, p.description, source_ip=p.source_ip, affected_assets=p.affected_assets
    )
    ticket, created = await IntakeService(session).ingest(
        TicketSource.WEBHOOK,
        title=p.title, description=p.description, external_ref=p.external_ref,
        severity=p.severity, category=p.category, ai_data=ai_data,
        ip_address=_client_ip(request),
        source_ip=p.source_ip, source_host=p.source_host,
        affected_assets=p.affected_assets, tags=p.tags,
    )
    return {"ticket_id": ticket.ticket_id, "created": created}


@router.post("/form", status_code=201)
async def intake_form(
    payload: FormPayload,
    request: Request,
    session: AsyncSession = Depends(get_session),
):
    """Formulario público de soporte. Sin autenticación, con límite por IP."""
    _require_flag("intake_form")
    ip = _client_ip(request)
    if payload.website:
        log.info("intake_form_honeypot", ip=ip)
        return {"ticket_id": None, "created": False}
    _rate_limit(ip)

    description = f"Solicitante: {payload.name} <{payload.email}>\n\n{payload.description}"
    ai_data = await _classify(payload.title, description)
    ticket, created = await IntakeService(session).ingest(
        TicketSource.FORM,
        title=payload.title, description=description, ai_data=ai_data, ip_address=ip,
    )
    return {"ticket_id": ticket.ticket_id, "created": created}


@router.post("/email", status_code=201)
async def intake_email(
    request: Request,
    x_webhook_signature: Optional[str] = Header(None),
    x_webhook_secret: Optional[str] = Header(None),
    session: AsyncSession = Depends(get_session),
):
    """Email entrante (webhook del proveedor): crea ticket o comenta uno existente."""
    _require_flag("intake_email")
    body = await request.body()
    _require_auth(body, x_webhook_secret, x_webhook_signature)
    try:
        payload = await request.json()
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid JSON")
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Invalid JSON")
    mail = parse_inbound_email(payload)
    if not mail["sender_email"] or not mail["body"]:
        raise HTTPException(status_code=422, detail="Missing 'from' or 'text'")

    ai_data = await _classify(mail["title"], mail["body"])
    ticket, action = await IntakeService(session).ingest_email(payload, ai_data=ai_data)
    return {"ticket_id": ticket.ticket_id, "action": action}
