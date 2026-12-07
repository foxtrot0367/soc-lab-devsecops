import json
from datetime import datetime
from typing import Literal, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field, ValidationError
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from backend.database import get_session
from backend.models import SiemRecord
from .intake import _require_auth

router = APIRouter(prefix="/siem", tags=["siem"])


class RecordIn(BaseModel):
    kind: Literal["metrics", "email"]
    ref: str = Field(min_length=1, max_length=255)
    score: Optional[int] = Field(default=None, ge=0, le=100)
    subject: Optional[str] = Field(default=None, max_length=256)
    recipient: Optional[str] = Field(default=None, max_length=256)
    payload: str = Field(min_length=1, max_length=2_000_000)
    created_at: Optional[datetime] = None


@router.post("/records", status_code=201)
async def ingest_record(
    request: Request,
    x_webhook_signature: Optional[str] = Header(None),
    x_webhook_secret: Optional[str] = Header(None),
    session: AsyncSession = Depends(get_session),
):
    """Registra un snapshot de métricas o un correo enviado por el SIEM (idempotente por `ref`)."""
    body = await request.body()
    _require_auth(body, x_webhook_secret, x_webhook_signature)
    try:
        p = RecordIn.model_validate_json(body)
    except ValidationError as e:
        raise HTTPException(status_code=422, detail=e.errors(include_url=False, include_context=False))

    if p.kind == "metrics":
        try:
            data = json.loads(p.payload)
        except ValueError:
            raise HTTPException(status_code=422, detail="payload de métricas no es JSON")
        if not isinstance(data, dict) or "categories" not in data or "score" not in data:
            raise HTTPException(status_code=422, detail="payload de métricas sin score/categories")

    existing = (await session.exec(select(SiemRecord).where(SiemRecord.ref == p.ref))).first()
    if existing:
        return {"id": existing.id, "created": False}

    record = SiemRecord(
        kind=p.kind, ref=p.ref, score=p.score, subject=p.subject,
        recipient=p.recipient, payload=p.payload,
        **({"created_at": p.created_at} if p.created_at else {}),
    )
    session.add(record)
    await session.flush()
    return {"id": record.id, "created": True}
