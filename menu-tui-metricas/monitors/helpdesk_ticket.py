#!/usr/bin/env python3
"""Crea un ticket en la mesa de ayuda (POST /intake/webhook, firmado HMAC) con la salida de un chequeo.

Uso: helpdesk_ticket.py --name NOMBRE --file SALIDA.txt [--severity HIGH] [--category OTHER] [--dry-run]
Idempotente: external_ref = monitor:NOMBRE:AAAAMMDD:firma, así que el mismo problema abre un ticket por día.
Solo biblioteca estándar. Lee SECRET_KEY de /opt/soc-tickets/.env.
"""
import argparse
import hashlib
import hmac
import json
import re
import socket
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ENV = Path("/opt/soc-tickets/.env")
URL = "http://127.0.0.1:8001/api/intake/webhook"
PROBLEM = re.compile(r"\[(FAIL|ERROR|CRIT|CRITICAL|FALLO|WARN|WARNING|ADVERTENCIA)\]", re.I)
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


def secret() -> bytes:
    for line in ENV.read_text().splitlines():
        m = re.match(r"\s*SECRET_KEY\s*=\s*(.*)", line)
        if m:
            return m.group(1).strip().strip("'\"").encode()
    sys.exit(f"SECRET_KEY no encontrada en {ENV}")


def build_payload(name: str, text: str, severity: str, category: str) -> dict:
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    problems = [l for l in lines if PROBLEM.search(l)]
    sig = hashlib.sha256(re.sub(r"\d", "", "\n".join(sorted(problems))).encode()).hexdigest()[:10]
    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    first = re.sub(r"^\[[A-Z]+\]\s*", "", problems[0]) if problems else "sin detalle"
    host = socket.gethostname()
    description = (
        f"Chequeo automático '{name}' en {host} detectó {len(problems)} problema(s):\n\n"
        + "\n".join(f"- {p}" for p in problems[:30])
        + "\n\n--- Salida (últimas líneas) ---\n" + "\n".join(lines[-60:])
    )[:19000]
    return {
        "title": f"[monitor] {name}: {first}"[:250],
        "description": description,
        "severity": severity,
        "category": category,
        "source_host": host,
        "tags": f"monitor,{name}",
        "external_ref": f"monitor:{name}:{day}:{sig}",
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--name", required=True)
    ap.add_argument("--file", required=True)
    ap.add_argument("--severity", default="HIGH", choices=sorted(SEVERITIES))
    ap.add_argument("--category", default="OTHER")
    ap.add_argument("--dry-run", action="store_true")
    a = ap.parse_args()

    payload = build_payload(a.name, Path(a.file).read_text(errors="replace"), a.severity, a.category)
    if a.dry_run:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    body = json.dumps(payload).encode()
    sig = "sha256=" + hmac.new(secret(), body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(URL, data=body, method="POST", headers={
        "Content-Type": "application/json", "X-Webhook-Signature": sig})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            print("helpdesk_ticket:", r.read().decode()[:200], file=sys.stderr)
            return 0
    except urllib.error.HTTPError as e:
        print(f"helpdesk_ticket: la mesa respondió {e.code}: {e.read()[:200]!r}", file=sys.stderr)
    except OSError as e:
        print(f"helpdesk_ticket: no se pudo contactar la mesa: {e}", file=sys.stderr)
    return 3


if __name__ == "__main__":
    sys.exit(main())
