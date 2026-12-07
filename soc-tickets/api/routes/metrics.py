from fastapi import APIRouter, Depends
from api.deps import require_admin, require_agent
from sqlmodel import select
from backend.database import get_session
from backend.models import Ticket, utcnow
from backend.feature_flags import get_flags
from backend.elk.mitre import CATEGORY_TO_MITRE, SEVERITY_ECS

router = APIRouter(prefix="/metrics", tags=["metrics"])


@router.get("/", dependencies=[Depends(require_agent)])
async def get_metrics(days: int = 30):
    async for session in get_session():
        from datetime import timedelta
        since = utcnow() - timedelta(days=days)

        tickets_q = await session.exec(select(Ticket).where(Ticket.created_at >= since))
        tickets = list(tickets_q.all())

        by_severity: dict[str, int] = {}
        by_status: dict[str, int] = {}
        by_category: dict[str, int] = {}
        by_mitre_tactic: dict[str, int] = {}
        risk_scores: list[float] = []
        resolution_hours: list[float] = []
        by_date: dict[str, int] = {}

        for t in tickets:
            by_severity[t.severity] = by_severity.get(t.severity, 0) + 1
            by_status[t.status] = by_status.get(t.status, 0) + 1
            by_category[t.category] = by_category.get(t.category, 0) + 1

            tactic = CATEGORY_TO_MITRE.get(t.category, CATEGORY_TO_MITRE["OTHER"])
            tactic_name = tactic["tactic"]["name"]
            by_mitre_tactic[tactic_name] = by_mitre_tactic.get(tactic_name, 0) + 1

            sev_data = SEVERITY_ECS.get(t.severity, SEVERITY_ECS["INFO"])
            risk_scores.append(sev_data["risk_score"])

            if t.resolved_at and t.created_at:
                hours = (t.resolved_at - t.created_at).total_seconds() / 3600
                resolution_hours.append(hours)

            date_key = t.created_at.strftime("%Y-%m-%dT00:00:00") if t.created_at else None
            if date_key:
                by_date[date_key] = by_date.get(date_key, 0) + 1

        return {
            "by_severity": by_severity,
            "by_status": by_status,
            "by_category": by_category,
            "by_mitre_tactic": by_mitre_tactic,
            "avg_risk_score": sum(risk_scores) / len(risk_scores) if risk_scores else None,
            "avg_resolution_hours": sum(resolution_hours) / len(resolution_hours) if resolution_hours else None,
            "tickets_over_time": [
                {"date": date, "count": count}
                for date, count in sorted(by_date.items())
            ],
        }


@router.get("/health")
async def health():
    # Público (lo usa el healthcheck de Docker): no expone configuración interna
    import sentry_sdk
    sentry_active = bool(sentry_sdk.get_client().dsn)
    return {"status": "ok", "sentry": "connected" if sentry_active else "no_dsn"}


@router.get("/flags", dependencies=[Depends(require_agent)])
async def list_flags():
    return get_flags().get_all()


@router.patch("/flags/{flag_name}", dependencies=[Depends(require_admin)])
async def toggle_flag(flag_name: str, body: dict):
    flags = get_flags()
    enabled = body.get("enabled")
    if enabled is None:
        from fastapi import HTTPException
        raise HTTPException(400, "Missing 'enabled' field")
    flags.set_flag(flag_name, enabled)
    return {"flag": flag_name, "enabled": enabled}
