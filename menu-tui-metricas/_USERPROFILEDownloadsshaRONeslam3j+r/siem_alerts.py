"""Lectura y organización de alertas SIEM para la TUI.

Fuentes:
  - /var/log/siem_alerts.jsonl  (espejo local de lo que sentry_report.py envía a Sentry)
  - /var/log/caddy_alerts.log   (caddy_alerts.sh)
  - /var/log/fail2ban.log       (bloqueos de IP)
"""
import json
import os
import re
from collections import Counter
from datetime import datetime

from rich.markup import escape

JSONL = "/var/log/siem_alerts.jsonl"
CADDY = "/var/log/caddy_alerts.log"
F2B = "/var/log/fail2ban.log"
TAIL_BYTES = 2_000_000

SEV_ORDER = ["CRITICA", "ALTA", "MEDIA", "INFO"]
SEV_COLOR = {"CRITICA": "bold red", "ALTA": "red", "MEDIA": "yellow", "INFO": "cyan"}
_SEV_MAP = {
    "CRITICO": "CRITICA", "CRÍTICO": "CRITICA", "CRITICAL": "CRITICA", "FATAL": "CRITICA",
    "ALTA": "ALTA", "ERROR": "ALTA", "FALLO": "ALTA",
    "MEDIA": "MEDIA", "WARNING": "MEDIA", "ADVERTENCIA": "MEDIA", "WARN": "MEDIA",
}
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CADDY = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) \[([^\]]+)\] (.*)$")
_F2B = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d),\d+ \S+\s+\[\d+\]: (\w+)\s+(.*)$")


def _sev(raw):
    return _SEV_MAP.get(str(raw).strip().upper(), "INFO")


def _tail_lines(path):
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            fh.seek(max(0, fh.tell() - TAIL_BYTES))
            return fh.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return []


def _parse_ts(text):
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).replace(tzinfo=None)
    except ValueError:
        return datetime.min


def _from_jsonl():
    for line in _tail_lines(JSONL):
        try:
            d = json.loads(line)
        except ValueError:
            continue
        yield {"ts": _parse_ts(d.get("ts", "")), "sev": _sev(d.get("level")),
               "source": d.get("name", "script"), "msg": d.get("title", "")}


def _from_caddy():
    for line in _tail_lines(CADDY):
        m = _CADDY.match(line)
        if m:
            yield {"ts": _parse_ts(m.group(1)), "sev": _sev(m.group(2)),
                   "source": "caddy", "msg": m.group(3)}


def _from_fail2ban():
    for line in _tail_lines(F2B):
        m = _F2B.match(line)
        if not m or not re.search(r"\b(Ban|Unban|Found)\b", m.group(3)):
            continue
        sev = "ALTA" if re.search(r"\bBan\b", m.group(3)) else "INFO"
        yield {"ts": _parse_ts(m.group(1)), "sev": sev, "source": "fail2ban", "msg": m.group(3)}


def load_alerts():
    alerts = [*_from_jsonl(), *_from_caddy(), *_from_fail2ban()]
    alerts.sort(key=lambda a: a["ts"], reverse=True)
    return alerts


def summarize(alerts):
    by_sev = Counter(a["sev"] for a in alerts)
    by_src = Counter(a["source"] for a in alerts)
    ips = Counter(ip for a in alerts if a["sev"] in ("CRITICA", "ALTA") for ip in _IP.findall(a["msg"]))
    return by_sev, by_src, ips


def render_summary(alerts):
    by_sev, by_src, ips = summarize(alerts)
    head = "  ".join(f"[{SEV_COLOR[s]}]{s}: {by_sev.get(s, 0)}[/]" for s in SEV_ORDER)
    lines = [f"[bold]Alertas SIEM[/bold]  total {len(alerts)}", head]
    if by_src:
        lines.append("Fuentes: " + ", ".join(f"{k} ({v})" for k, v in by_src.most_common(5)))
    if ips:
        lines.append("Top IPs: " + ", ".join(f"{k} ({v})" for k, v in ips.most_common(5)))
    if not alerts:
        lines.append("[green]Sin alertas registradas.[/green]")
    return "\n".join(lines)


def render_rows(alerts, only_high=False, limit=300):
    rows = []
    for sev in SEV_ORDER:
        if only_high and sev not in ("CRITICA", "ALTA"):
            continue
        group = [a for a in alerts if a["sev"] == sev][:limit]
        if not group:
            continue
        rows.append(f"\n[{SEV_COLOR[sev]}]━━ {sev} ({len(group)}) ━━[/]")
        for a in group:
            ts = a["ts"].strftime("%m-%d %H:%M:%S") if a["ts"] != datetime.min else "--"
            rows.append(f"{ts}  [dim]{escape(a['source']):<14}[/dim] {escape(a['msg'])[:200]}")
    return rows
