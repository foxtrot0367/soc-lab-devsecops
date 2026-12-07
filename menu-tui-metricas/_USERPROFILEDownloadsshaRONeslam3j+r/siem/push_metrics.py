#!/usr/bin/env python3
"""Envía a la mesa de ayuda el snapshot de métricas NIST CSF (espejo del TUI).

Con --email-sent REF registra además el correo del reporte como ya enviado.
"""
import argparse
import hashlib
import hmac
import html
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
METRIC = BASE / "cybersecurity_metric.py"
PY = BASE / ".venv" / "bin" / "python"
ENV = Path("/opt/soc-tickets/.env")
URL = "http://127.0.0.1:8001/api/siem/records"


def secret() -> bytes:
    for line in ENV.read_text().splitlines():
        m = re.match(r"\s*SECRET_KEY\s*=\s*(.*)", line)
        if m:
            return m.group(1).strip().strip("'\"").encode()
    sys.exit("SECRET_KEY no encontrada en " + str(ENV))


def snapshot() -> dict:
    py = str(PY) if PY.exists() else sys.executable
    out = subprocess.run([py, str(METRIC), "--json"], capture_output=True, text=True, timeout=180)
    if out.returncode != 0:
        sys.exit("cybersecurity_metric.py falló: " + out.stderr[-300:])
    return json.loads(out.stdout)


def post(record: dict) -> dict:
    body = json.dumps(record).encode()
    sig = "sha256=" + hmac.new(secret(), body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(URL, data=body, method="POST", headers={
        "Content-Type": "application/json", "X-Webhook-Signature": sig})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        sys.exit(f"mesa respondió {e.code}: {e.read()[:200]!r}")


def email_html(m: dict) -> str:
    rows = ""
    for fn, c in m["categories"].items():
        color = "#1a7f37" if c["score"] >= 90 else ("#9a6700" if c["score"] >= 60 else "#cf222e")
        rows += (f"<tr><td style='padding:6px 12px;border-bottom:1px solid #eee'>{fn}</td>"
                 f"<td style='padding:6px 12px;border-bottom:1px solid #eee;text-align:center'>{c['passed']}/{c['count']}</td>"
                 f"<td style='padding:6px 12px;border-bottom:1px solid #eee;text-align:right;color:{color};font-weight:bold'>{c['score']}%</td></tr>")
    fails = "".join(f"<li><b>{html.escape(c['category'])}</b> - {html.escape(c['name'])}: {html.escape(str(c.get('detail', '')))}</li>"
                    for c in m["checks"] if not c["passed"]) or "<li>Sin checks fallidos</li>"
    ts = m["timestamp"][:16].replace("T", " ")
    return f"""<div style="font-family:Arial,Helvetica,sans-serif;max-width:620px;margin:auto;color:#24292f">
<div style="background:#0b1f3a;color:#fff;padding:18px 24px;border-radius:8px 8px 0 0">
<div style="font-size:12px;letter-spacing:2px;opacity:.8">ACME TECH SECURITY</div>
<div style="font-size:20px;font-weight:bold">Reporte de madurez de ciberseguridad (NIST CSF 2.0)</div></div>
<div style="border:1px solid #d0d7de;border-top:0;padding:20px 24px;border-radius:0 0 8px 8px">
<p>Prueba del canal de alertas (Sentry &rarr; sentry-resend &rarr; Resend). Estado de las metricas al {ts} UTC.</p>
<div style="text-align:center;margin:18px 0"><div style="font-size:46px;font-weight:bold;color:#0b1f3a">{m['score']}<span style="font-size:20px">/100</span></div>
<div style="color:#1a7f37;font-weight:bold">{html.escape(m['status'])}</div></div>
<table style="border-collapse:collapse;width:100%;font-size:14px"><tr style="background:#f6f8fa"><th style="padding:6px 12px;text-align:left">Funcion</th><th style="padding:6px 12px">Checks</th><th style="padding:6px 12px;text-align:right">Puntaje</th></tr>{rows}</table>
<h3 style="margin-top:22px">Puntos a mejorar</h3><ul>{fails}</ul>
<p style="font-size:12px;color:#57606a;margin-top:24px">ACME Tech Security &middot; techsecuresas.xyz</p></div></div>"""


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--email-sent", metavar="RESEND_ID", help="registra también el correo ya enviado")
    ap.add_argument("--to", default="sharonbritofern@gmail.com")
    ap.add_argument("--email-created-at", help="ISO UTC del envío real")
    a = ap.parse_args()

    m = snapshot()
    now = datetime.now(timezone.utc)
    print("snapshot:", post({"kind": "metrics", "ref": "metrics-" + now.strftime("%Y%m%dT%H%M%S"),
                             "score": m["score"], "payload": json.dumps(m), "created_at": now.isoformat()}))
    if a.email_sent:
        rec = {"kind": "email", "ref": "email-" + a.email_sent, "score": m["score"],
               "subject": f"[ACME Tech Security] Reporte de madurez NIST CSF - {m['score']}/100",
               "recipient": a.to, "payload": email_html(m)}
        if a.email_created_at:
            rec["created_at"] = a.email_created_at
        print("correo:", post(rec))


if __name__ == "__main__":
    main()
