#!/usr/bin/env bash
# Analiza el access.log de Caddy (JSON): respuestas 400/403/405, rutas sospechosas y IPs ruidosas.
# Sustituye a caddy_alerts.sh (que no bloqueaba nada útil y dependía de /var/log/caddy). No toca iptables.
LOG=${LOG:-/opt/caddy/logs/access.log}
WINDOW=${WINDOW:-300}                       # segundos
STALE_HOURS=${STALE_HOURS:-24}
WARN_N=${WARN_N:-20}; FAIL_N=${FAIL_N:-100}

if [ ! -f "$LOG" ]; then echo "[WARN] No existe $LOG"; exit 0; fi
age_h=$(( ( $(date +%s) - $(stat -c %Y "$LOG") ) / 3600 ))
if [ "$age_h" -ge "$STALE_HOURS" ]; then
  echo "[WARN] $LOG sin escrituras desde hace ${age_h} h: Caddy no está registrando accesos, el WAF está ciego"
  exit 0
fi

tail -n 50000 "$LOG" | WINDOW="$WINDOW" WARN_N="$WARN_N" FAIL_N="$FAIL_N" python3 -c '
import collections, json, os, re, sys, time
window, warn_n, fail_n = int(os.environ["WINDOW"]), int(os.environ["WARN_N"]), int(os.environ["FAIL_N"])
cutoff = time.time() - window
SUSP = re.compile(r"wp-admin|wp-login|\.env|\.git/|phpmyadmin|etc/passwd|\.\./|xmlrpc|/cgi-bin|\.php", re.I)
bad = collections.Counter(); susp = collections.Counter(); total = 0
for line in sys.stdin:
    try:
        e = json.loads(line)
    except ValueError:
        continue
    if e.get("ts", 0) < cutoff:
        continue
    total += 1
    r = e.get("request", {})
    ip = r.get("client_ip") or r.get("remote_ip") or "?"
    if e.get("status") in (400, 403, 405):
        bad[ip] += 1
    if SUSP.search(r.get("uri", "")):
        susp[ip] += 1
def top(c): return ", ".join(f"{k}({v})" for k, v in c.most_common(3)) or "ninguna"
worst = max([*bad.values(), *susp.values()], default=0)
lvl = "FAIL" if worst >= fail_n else "WARN" if worst >= warn_n else "OK"
print(f"[{lvl}] {total} peticiones en {window // 60} min. 4xx WAF: {sum(bad.values())} (top {top(bad)}). Rutas sospechosas: {sum(susp.values())} (top {top(susp)})")
'
