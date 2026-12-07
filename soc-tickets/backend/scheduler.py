import structlog
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from backend.jobs import JOB_REGISTRY

log = structlog.get_logger(__name__)

_scheduler: AsyncIOScheduler | None = None


def get_scheduler() -> AsyncIOScheduler:
    global _scheduler
    if _scheduler is None:
        _scheduler = AsyncIOScheduler(timezone="UTC")
    return _scheduler


def start_scheduler() -> None:
    scheduler = get_scheduler()

    # Cada 5 min: verificar SLA vencidos
    scheduler.add_job(
        JOB_REGISTRY["sla_check"],
        trigger=IntervalTrigger(minutes=5),
        id="sla_check",
        name="SLA Breach Check",
        replace_existing=True,
        misfire_grace_time=60,
    )

    # Cada 10 min: auto-escalar CRITICAL sin asignar
    scheduler.add_job(
        JOB_REGISTRY["auto_escalate"],
        trigger=IntervalTrigger(minutes=10),
        id="auto_escalate",
        name="Auto-Escalate Critical",
        replace_existing=True,
        misfire_grace_time=60,
    )

    # Todos los días a las 08:00 UTC: reporte diario
    scheduler.add_job(
        JOB_REGISTRY["daily_report"],
        trigger=CronTrigger(hour=8, minute=0),
        id="daily_report",
        name="Daily SOC Report",
        replace_existing=True,
    )

    # Cada minuto: entregar notificaciones del outbox
    scheduler.add_job(
        JOB_REGISTRY["deliver_notifications"],
        trigger=IntervalTrigger(minutes=1),
        id="deliver_notifications",
        name="Deliver Notifications",
        replace_existing=True,
        misfire_grace_time=30,
    )

    # Cada minuto: health check
    scheduler.add_job(
        JOB_REGISTRY["health_check"],
        trigger=IntervalTrigger(minutes=1),
        id="health_check",
        name="Health Check",
        replace_existing=True,
        misfire_grace_time=30,
    )

    scheduler.start()
    log.info("scheduler_started", jobs=[j.id for j in scheduler.get_jobs()])


def stop_scheduler() -> None:
    scheduler = get_scheduler()
    if scheduler.running:
        scheduler.shutdown(wait=False)
        log.info("scheduler_stopped")


def list_jobs() -> list[dict]:
    scheduler = get_scheduler()
    return [
        {
            "id":        job.id,
            "name":      job.name,
            "next_run":  job.next_run_time.isoformat() if job.next_run_time else None,
            "trigger":   str(job.trigger),
        }
        for job in scheduler.get_jobs()
    ]
