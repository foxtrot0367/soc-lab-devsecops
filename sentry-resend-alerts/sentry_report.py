#!/usr/bin/env python3
"""Evalúa scripts o logs del servidor y reporta a Sentry con la captura del log.

Sentry es la fuente única: guarda el evento y el log completo (adjunto), y la regla
de alerta dispara el webhook -> correo con Resend (con las últimas líneas del log).

Uso:
  # 1) Ejecutar un script, evaluarlo y reportar si falla / tiene advertencias
  sentry_report.py --name autodiagnostico -- /opt/ciberseguridad_tui/autodiagnostico.sh

  # 2) Reportar las últimas líneas de un log existente
  sentry_report.py --name caddy --file /opt/caddy/logs/access.log --lines 200

  # 3) Recibir la salida por tubería
  algun_comando 2>&1 | sentry_report.py --name mi-chequeo

Sin dependencias (solo librería estándar). Lee SENTRY_DSN del entorno o de
/opt/sentry-resend-alerts/.env.

Evaluación:
  error    -> código de salida != 0, o una línea coincide con --fail-on
  warning  -> una línea coincide con --warn-on
  info     -> todo bien (no se envía nada salvo con --always)
En modo script, el código de salida original se conserva (cron/systemd lo siguen viendo).
"""
import argparse
import datetime
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlparse

ENV_FILE = "/opt/sentry-resend-alerts/.env"
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
DEFAULT_FAIL = (
    r"\[(FAIL|FAILED|ERROR|ERR|CRIT|CRITICAL|CRITICO|CRÍTICO|FALLO|FATAL|ALERTA|PELIGRO)\]"
    r"|\b(CRITICAL|FATAL|Traceback)\b|command not found|Permission denied"
)
DEFAULT_WARN = r"\[(WARN|WARNING|ADVERTENCIA|AVISO)\]|\bWARNING\b"
MAX_ATTACHMENT = 500_000   # bytes del log completo que se adjuntan
MAX_TAIL_CHARS = 6000      # texto del log que viaja dentro del evento (y del correo)


def load_dsn(cli_value):
    dsn = cli_value or os.environ.get("SENTRY_DSN")
    if not dsn and os.path.exists(ENV_FILE):
        with open(ENV_FILE, encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("SENTRY_DSN="):
                    dsn = line.split("=", 1)[1].strip().strip("\"'")
    return dsn


def run_command(cmd, timeout):
    start = time.time()
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        out, rc = p.stdout, p.returncode
    except subprocess.TimeoutExpired as exc:
        out = (exc.stdout or b"") + f"\n[ERROR] Timeout tras {timeout}s".encode()
        rc = 124
    except FileNotFoundError:
        out, rc = f"[ERROR] No existe el comando: {cmd[0]}".encode(), 127
    except PermissionError:
        out, rc = f"[ERROR] Sin permiso para ejecutar: {cmd[0]}".encode(), 126
    return out.decode("utf-8", "replace"), rc, time.time() - start


def read_file_tail(path, lines):
    with open(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        fh.seek(max(0, size - 2_000_000))
        data = fh.read().decode("utf-8", "replace")
    return "\n".join(data.splitlines()[-lines:])


def evaluate(text, rc, fail_re, warn_re):
    lines = [l for l in text.splitlines() if l.strip()]
    fails = [l.strip() for l in lines if fail_re.search(l)]
    warns = [l.strip() for l in lines if warn_re.search(l)]
    if (rc not in (0, None)) or fails:
        level = "error"
    elif warns:
        level = "warning"
    else:
        level = "info"
    return level, fails, warns


def build_envelope(name, level, status, rc, duration, cmd, matched, text, env, host, title):
    event_id = uuid.uuid4().hex
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    tail = text[-MAX_TAIL_CHARS:]
    event = {
        "event_id": event_id,
        "timestamp": now,
        "platform": "other",
        "level": level,
        "logger": "sentry-report",
        "server_name": host,
        "environment": env,
        "message": f"[{name}] {title}"[:400],
        # mismo script + mismo nivel = un solo issue (no se multiplican las alertas)
        "fingerprint": ["log-report", name, level],
        "tags": {"source": "log-report", "script": name, "status": status, "host": host},
        "extra": {
            "exit_code": rc,
            "duration_s": round(duration, 1) if duration is not None else None,
            "command": " ".join(cmd) if cmd else None,
            "matched_lines": matched[:20],
            "log_tail": tail,
        },
    }
    ev_bytes = json.dumps(event, ensure_ascii=False).encode("utf-8")
    att_bytes = text.encode("utf-8")[-MAX_ATTACHMENT:]
    parts = [
        json.dumps({"event_id": event_id, "sent_at": now}).encode(),
        json.dumps({"type": "event", "length": len(ev_bytes)}).encode(),
        ev_bytes,
        json.dumps({
            "type": "attachment", "length": len(att_bytes), "filename": f"{name}.log",
            "content_type": "text/plain", "attachment_type": "event.attachment",
        }).encode(),
        att_bytes,
    ]
    return event, b"\n".join(parts) + b"\n"


def send(dsn, body):
    u = urlparse(dsn)
    url = f"{u.scheme}://{u.hostname}{':' + str(u.port) if u.port else ''}/api/{u.path.strip('/')}/envelope/"
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={
            "Content-Type": "application/x-sentry-envelope",
            "X-Sentry-Auth": f"Sentry sentry_version=7, sentry_key={u.username}, sentry_client=sentry-report/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=20) as resp:
        return resp.status, resp.read().decode("utf-8", "replace")


SIEM_JSONL = "/var/log/siem_alerts.jsonl"


def mirror_local(name, level, title):
    try:
        rec = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
               "level": level, "name": name, "title": title}
        with open(SIEM_JSONL, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except OSError:
        pass


def main():
    ap = argparse.ArgumentParser(description="Evalúa scripts/logs y reporta a Sentry")
    ap.add_argument("--name", required=True, help="Nombre corto del script/chequeo (agrupa los issues)")
    ap.add_argument("--file", help="Reportar las últimas líneas de este archivo de log")
    ap.add_argument("--lines", type=int, default=100, help="Líneas a capturar con --file (def. 100)")
    ap.add_argument("--fail-on", default=DEFAULT_FAIL, help="Regex que marca error")
    ap.add_argument("--warn-on", default=DEFAULT_WARN, help="Regex que marca advertencia")
    ap.add_argument("--always", action="store_true", help="Enviar también cuando todo está OK (latido)")
    ap.add_argument("--timeout", type=int, default=600, help="Segundos máximos del script (def. 600)")
    ap.add_argument("--env", default=os.environ.get("APP_ENV", "production"))
    ap.add_argument("--dsn", help="DSN de Sentry (por defecto SENTRY_DSN o el .env del relay)")
    ap.add_argument("--dry-run", action="store_true", help="Mostrar el evento sin enviarlo")
    ap.add_argument("command", nargs="*", help="Después de -- : script y argumentos a ejecutar")
    args = ap.parse_args()

    fail_re = re.compile(args.fail_on, re.I if args.fail_on is not DEFAULT_FAIL else 0)
    warn_re = re.compile(args.warn_on)
    host = socket.gethostname()
    cmd, rc, duration = args.command, None, None

    if cmd:
        text, rc, duration = run_command(cmd, args.timeout)
    elif args.file:
        text = read_file_tail(args.file, args.lines)
    elif not sys.stdin.isatty():
        text = sys.stdin.read()
    else:
        ap.error("indica un comando después de --, --file o envía datos por tubería")

    text = ANSI.sub("", text)
    sys.stdout.write(text if text.endswith("\n") or not text else text + "\n")  # conserva la salida para cron

    level, fails, warns = evaluate(text, rc, fail_re, warn_re)
    status = {"error": "FALLO", "warning": "ADVERTENCIA", "info": "OK"}[level]
    matched = fails or warns
    if level == "error":
        title = (fails[0][:200] if fails else f"terminó con código {rc}")
    elif level == "warning":
        title = warns[0][:200]
    else:
        title = "ejecución correcta"

    exit_code = rc if rc is not None else 0
    if level == "info" and not args.always:
        return exit_code

    event, body = build_envelope(args.name, level, status, rc, duration, cmd, matched, text,
                                 args.env, host, title)
    if args.dry_run:
        print(json.dumps(event, indent=2, ensure_ascii=False), file=sys.stderr)
        return exit_code

    mirror_local(args.name, level, title)
    dsn = load_dsn(args.dsn)
    if not dsn:
        print("sentry_report: falta SENTRY_DSN (entorno, --dsn o /opt/sentry-resend-alerts/.env)", file=sys.stderr)
        return exit_code or 3
    try:
        code, resp = send(dsn, body)
        print(f"sentry_report: {status} enviado a Sentry ({code}) {resp}", file=sys.stderr)
    except (urllib.error.URLError, OSError) as exc:
        print(f"sentry_report: no se pudo enviar a Sentry: {exc}", file=sys.stderr)
        return exit_code or 3
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
