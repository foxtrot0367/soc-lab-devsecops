"""Espejo web del TUI: madurez NIST CSF y correos de alerta que registra el SIEM."""
import json

from fasthtml.common import H2, H3, P, Div, Span, Table, Tr, Th, Td, Main, Details, Summary, Iframe, Ul, Li
from sqlmodel import select
from starlette.exceptions import HTTPException

from backend.database import AsyncSessionLocal
from backend.models import SiemRecord
from .layout import is_agent, navbar, rt

FUNCTIONS = ("Govern", "Identify", "Protect", "Detect", "Respond", "Recover")


def _color(score: int) -> str:
    return "#22c55e" if score >= 90 else "#f97316" if score >= 60 else "#ef4444"


def _when(rec: SiemRecord) -> str:
    return rec.created_at.strftime("%Y-%m-%d %H:%M UTC")


def _function_card(name: str, cat: dict):
    score = cat["score"]
    return Div(
        Span(f"{score}%", cls="stat-number", style=f"color:{_color(score)};"),
        P(name, cls="stat-label"),
        Div(Div(style=f"width:{score}%;height:6px;background:{_color(score)};border-radius:3px;"),
            style="background:#262626;border-radius:3px;margin:.25rem 0;"),
        P(f"{cat['passed']}/{cat['count']} checks", cls="hint"),
        cls="stat-card",
    )


@rt("/siem", methods=["GET"])
async def siem_page(req):
    user = req.scope["user"]
    if not is_agent(user):
        raise HTTPException(403, "La madurez NIST es solo para agentes")
    async with AsyncSessionLocal() as session:
        metrics = (await session.exec(
            select(SiemRecord).where(SiemRecord.kind == "metrics")
            .order_by(SiemRecord.created_at.desc()).limit(20))).all()
        emails = (await session.exec(
            select(SiemRecord).where(SiemRecord.kind == "email")
            .order_by(SiemRecord.created_at.desc()).limit(10))).all()

    if metrics:
        data = json.loads(metrics[0].payload)
        score = data["score"]
        cats = data.get("categories", {})
        failing = [c for c in data.get("checks", []) if not c.get("passed")]
        top = Div(
            Div(Span(str(score), cls="stat-number", style=f"color:{_color(score)};font-size:3rem;"),
                P(f"de 100 · {data.get('status', '')} · {_when(metrics[0])}", cls="stat-label"),
                cls="stat-card"),
            *[_function_card(fn, cats[fn]) for fn in FUNCTIONS if fn in cats],
            cls="stats-grid",
        )
        pending = Div(
            H3("Puntos a mejorar"),
            Ul(*[Li(f"{c['category']} · {c['name']}: {c.get('detail', '')}") for c in failing])
            if failing else P("Sin checks fallidos.", cls="hint"),
            cls="card",
        )
        history = Div(
            P("Histórico de snapshots", cls="chart-title"),
            Table(Tr(Th("Fecha"), Th("Puntaje")),
                  *[Tr(Td(_when(m)), Td(str(m.score))) for m in metrics]),
            cls="card",
        )
    else:
        top = P("Aún no hay snapshots. El SIEM los envía con push_metrics.py.", cls="hint")
        pending = history = ""

    mail = Div(
        H3("Correos de alerta enviados"),
        *[Details(
            Summary(f"{_when(e)} · {e.subject or '(sin asunto)'} → {e.recipient or '—'}"),
            Iframe(srcdoc=e.payload, sandbox="",
                   style="width:100%;height:560px;border:1px solid #333;background:#fff;"),
        ) for e in emails] or [P("Aún no hay correos registrados.", cls="hint")],
        cls="card",
    )
    return (
        navbar(user),
        Main(Div(
            H2("Madurez NIST CSF (espejo del TUI)", style="margin:0 0 1rem 0;"),
            top, pending, history, mail,
            cls="container",
        )),
    )
