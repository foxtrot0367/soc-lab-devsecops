import hmac
import hashlib
import structlog
from fastapi import APIRouter, Request, HTTPException, Header
from typing import Optional
from backend.jobs import JOB_REGISTRY
from backend.scheduler import list_jobs
from backend.config import get_settings

router = APIRouter(prefix="/webhooks", tags=["webhooks"])
log = structlog.get_logger(__name__)
settings = get_settings()

WEBHOOK_SECRET = settings.secret_key


def _verify_signature(body: bytes, signature: str | None) -> bool:
    """Verifica firma HMAC-SHA256 del payload."""
    if not signature:
        return False
    expected = "sha256=" + hmac.new(
        WEBHOOK_SECRET.encode(), body, hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(expected, signature)


@router.post("/trigger/{job_name}")
async def trigger_job(
    job_name: str,
    request: Request,
    x_webhook_signature: Optional[str] = Header(None),
    x_webhook_secret: Optional[str] = Header(None),
):
    """
    Dispara un trabajo SOC vía webhook.

    Autenticación (elige una):
      - Header X-Webhook-Signature: sha256=<hmac_sha256(body, SECRET_KEY)>
      - Header X-Webhook-Secret: <SECRET_KEY>  (para pruebas rápidas)
    """
    if job_name not in JOB_REGISTRY:
        raise HTTPException(
            status_code=404,
            detail=f"Job '{job_name}' not found. Available: {list(JOB_REGISTRY.keys())}",
        )

    body = await request.body()

    # Verificación de autenticidad
    secret_ok = x_webhook_secret == WEBHOOK_SECRET
    sig_ok = _verify_signature(body, x_webhook_signature)

    if not secret_ok and not sig_ok:
        log.warning("webhook_unauthorized", job=job_name,
                    ip=request.client.host if request.client else "unknown")
        raise HTTPException(status_code=401, detail="Invalid webhook signature or secret")

    log.info("webhook_triggered", job=job_name, ip=request.client.host if request.client else "unknown")

    try:
        result = await JOB_REGISTRY[job_name]()
        return {"ok": True, "job": job_name, "result": result}
    except Exception as e:
        log.error("webhook_job_failed", job=job_name, error=str(e))
        raise HTTPException(status_code=500, detail=f"Job failed: {e}")


@router.get("/jobs")
async def get_jobs(x_webhook_secret: Optional[str] = Header(None)):
    """Lista todos los trabajos programados y su próxima ejecución."""
    if x_webhook_secret != WEBHOOK_SECRET:
        raise HTTPException(status_code=401, detail="Invalid secret")
    return {"jobs": list_jobs()}


@router.get("/jobs/available")
async def get_available_jobs():
    """Lista los trabajos disponibles para disparar (público)."""
    return {
        "jobs": [
            {"name": "sla_check",     "description": "Verifica SLA vencidos y escala tickets"},
            {"name": "auto_escalate", "description": "Escala CRITICAL sin asignar tras 30 min"},
            {"name": "daily_report",  "description": "Genera reporte diario e indexa en ELK"},
            {"name": "health_check",  "description": "Verifica conectividad PostgreSQL + Elasticsearch"},
        ]
    }
