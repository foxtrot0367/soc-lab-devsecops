"""Relay de alertas: Sentry (webhook) -> Resend (correo).

Issue #30 - EMISIÓN DE ALERTAS POR SENTRY
"""
import hashlib
import hmac
import html
import json
import logging
import os
import time

import httpx
from fastapi import FastAPI, Header, HTTPException, Request

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("sentry-resend")

RESEND_API_KEY = os.environ["RESEND_API_KEY"]
MAIL_FROM = os.environ["MAIL_FROM"]  # ej: "Alertas CEFIT <alertas@tudominio.com>"
MAIL_TO = [e.strip() for e in os.environ["MAIL_TO"].split(",") if e.strip()]
SENTRY_CLIENT_SECRET = os.environ["SENTRY_CLIENT_SECRET"]
TEST_TOKEN = os.getenv("TEST_TOKEN", "")
MIN_LEVEL = os.getenv("MIN_LEVEL", "warning").lower()
COOLDOWN_SECONDS = int(os.getenv("COOLDOWN_SECONDS", "900"))
APP_NAME = os.getenv("APP_NAME", "ciberseguridad_tui")

LEVELS = {"debug": 0, "info": 1, "warning": 2, "error": 3, "fatal": 4}
COLORS = {"debug": "#6b7280", "info": "#3b82f6", "warning": "#f59e0b",
          "error": "#ef4444", "fatal": "#dc2626"}

app = FastAPI(title="Sentry → Resend", docs_url=None, redoc_url=None)
_last_sent: dict[str, float] = {}


def verify_signature(body: bytes, signature: str | None) -> bool:
    if not signature:
        return False
    expected = hmac.new(SENTRY_CLIENT_SECRET.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


def parse_event(payload: dict) -> dict:
    """Normaliza el payload de Sentry (event_alert / issue / legacy)."""
    data = payload.get("data", payload)
    event = data.get("event", {}) or {}
    issue = data.get("issue", {}) or {}
    log.info("Evento de Sentry: claves=%s", sorted(event.keys()))
    rule = data.get("triggered_rule") or payload.get("triggered_rule") or ""
    level = (event.get("level") or issue.get("level") or payload.get("level") or "error").lower()
    return {
        "id": str(issue.get("id") or event.get("issue_id") or event.get("event_id") or payload.get("id") or "n/a"),
        "title": event.get("title") or issue.get("title") or payload.get("message") or "Evento sin título",
        "level": level if level in LEVELS else "error",
        "project": event.get("project") or (payload.get("project_name") or payload.get("project") or "n/a"),
        "environment": event.get("environment") or "n/a",
        "culprit": event.get("culprit") or issue.get("culprit") or "",
        "url": event.get("web_url") or issue.get("web_url") or payload.get("url") or payload.get("web_url") or "",
        "rule": rule if isinstance(rule, str) else str(rule),
        "log": str((event.get("extra") or {}).get("log_tail") or ""),
        "time": event.get("datetime") or time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
    }


def render_html(ev: dict) -> str:
    esc = {k: html.escape(str(v)) for k, v in ev.items()}
    color = COLORS[ev["level"]]
    rows = "".join(
        f'<tr><td style="padding:6px 12px;color:#9ca3af">{label}</td>'
        f'<td style="padding:6px 12px;color:#e5e7eb">{esc[key]}</td></tr>'
        for label, key in [("Proyecto", "project"), ("Entorno", "environment"),
                           ("Origen", "culprit"), ("Regla", "rule"), ("Fecha", "time")]
        if ev[key]
    )
    log_block = ""
    if ev["log"]:
        log_block = (
            '<div style="margin-top:16px;color:#9ca3af;font-size:12px">Captura de log (últimas líneas)</div>'
            '<pre style="background:#0d1117;color:#e5e7eb;padding:12px;border-radius:6px;font-size:12px;'
            f'white-space:pre-wrap;word-break:break-word">{html.escape(ev["log"][-3500:])}</pre>'
        )
    button = (f'<a href="{esc["url"]}" style="display:inline-block;margin-top:16px;padding:10px 18px;'
              f'background:{color};color:#fff;text-decoration:none;border-radius:6px">Ver en Sentry</a>'
              ) if ev["url"].startswith("http") else ""
    return f"""<div style="background:#0d1117;padding:24px;font-family:Arial,sans-serif">
<div style="max-width:600px;margin:auto;background:#161b22;border-radius:10px;border-top:4px solid {color};padding:20px">
<div style="color:{color};font-weight:bold;text-transform:uppercase;font-size:12px">{esc['level']} · {html.escape(APP_NAME)}</div>
<h2 style="color:#f3f4f6;margin:8px 0 16px">{esc['title']}</h2>
<table style="width:100%;border-collapse:collapse;font-size:14px">{rows}</table>{log_block}{button}
<p style="color:#6b7280;font-size:11px;margin-top:20px">Alerta automática de seguridad y disponibilidad.</p>
</div></div>"""


async def send_email(subject: str, html_body: str) -> str:
    async with httpx.AsyncClient(timeout=15) as client:
        r = await client.post(
            "https://api.resend.com/emails",
            headers={"Authorization": f"Bearer {RESEND_API_KEY}"},
            json={"from": MAIL_FROM, "to": MAIL_TO, "subject": subject, "html": html_body},
        )
    if r.status_code >= 300:
        log.error("Resend %s: %s", r.status_code, r.text)
        raise HTTPException(502, "Fallo al enviar el correo con Resend")
    return r.json().get("id", "")


@app.get("/health")
async def health():
    return {"status": "ok"}


@app.post("/webhook/sentry")
async def sentry_webhook(
    request: Request,
    sentry_hook_signature: str | None = Header(default=None),
    sentry_hook_resource: str | None = Header(default=None),
):
    body = await request.body()
    if not verify_signature(body, sentry_hook_signature):
        raise HTTPException(401, "Firma inválida")
    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        raise HTTPException(400, "JSON inválido")

    if sentry_hook_resource == "installation":
        return {"ok": True, "skipped": "installation"}

    ev = parse_event(payload)
    if LEVELS[ev["level"]] < LEVELS.get(MIN_LEVEL, 2):
        return {"ok": True, "skipped": "below_threshold"}

    now = time.time()
    if now - _last_sent.get(ev["id"], 0) < COOLDOWN_SECONDS:
        return {"ok": True, "skipped": "cooldown"}
    _last_sent[ev["id"]] = now

    subject = f"[{ev['level'].upper()}] {ev['project']}: {ev['title']}"[:200]
    mail_id = await send_email(subject, render_html(ev))
    log.info("Alerta enviada issue=%s level=%s resend_id=%s", ev["id"], ev["level"], mail_id)
    return {"ok": True, "resend_id": mail_id}


@app.post("/test")
async def test_email(x_test_token: str | None = Header(default=None)):
    if not TEST_TOKEN or not hmac.compare_digest(x_test_token or "", TEST_TOKEN):
        raise HTTPException(401, "No autorizado")
    ev = parse_event({"data": {"event": {
        "title": "Correo de prueba: integración Sentry + Resend", "level": "error",
        "project": APP_NAME, "environment": "production", "culprit": "test"}}})
    return {"ok": True, "resend_id": await send_email("[TEST] Alertas Sentry", render_html(ev))}
