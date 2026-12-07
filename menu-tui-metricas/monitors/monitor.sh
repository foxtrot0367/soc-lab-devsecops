#!/usr/bin/env bash
# Ejecuta un chequeo y reporta SOLO si falla: a Sentry (+correo vía relay) y/o a la mesa de ayuda.
# Uso: monitor.sh NOMBRE [--sentry] [--ticket] [--repeat-hours N] [--category CAT] -- comando [args]
# El chequeo debe imprimir líneas [OK]/[WARN]/[FAIL]. Sentry recibe WARN y FAIL; la mesa solo FAIL.
# Anti-spam: el mismo problema (mismas líneas sin dígitos) se reporta una vez cada --repeat-hours (def. 6).
set -u

SENTRY=/opt/sentry-resend-alerts/sentry_report.py
TICKET=/opt/menu-tui-metricas/monitors/helpdesk_ticket.py
STATE_DIR=/var/lib/soar-monitors

name="${1:?uso: monitor.sh NOMBRE [--sentry] [--ticket] -- cmd}"; shift
use_sentry=0; use_ticket=0; repeat=6; category=OTHER
while [ $# -gt 0 ]; do
  case "$1" in
    --sentry) use_sentry=1 ;;
    --ticket) use_ticket=1 ;;
    --repeat-hours) repeat="$2"; shift ;;
    --category) category="$2"; shift ;;
    --) shift; break ;;
    *) echo "opción desconocida: $1" >&2; exit 2 ;;
  esac
  shift
done
[ $# -gt 0 ] || { echo "falta el comando tras --" >&2; exit 2; }

mkdir -p "$STATE_DIR"
exec 9>"$STATE_DIR/$name.lock"
flock -n 9 || { echo "$(date -u +%FT%TZ) $name: ya hay una ejecución en curso"; exit 0; }

out="$(mktemp)"; trap 'rm -f "$out"' EXIT
timeout 300 "$@" >"$out" 2>&1
rc=$?
[ "$rc" -ne 0 ] && echo "[FAIL] $name terminó con código $rc" >>"$out"

fails=$(grep -ciE '\[(FAIL|ERROR|CRIT|CRITICAL|FALLO)\]' "$out")
warns=$(grep -ciE '\[(WARN|WARNING|ADVERTENCIA)\]' "$out")
if   [ "$fails" -gt 0 ]; then status=fail
elif [ "$warns" -gt 0 ]; then status=warn
else status=ok; fi

echo "$(date -u +%FT%TZ) $name status=$status fails=$fails warns=$warns rc=$rc"

state="$STATE_DIR/$name.state"
sig=$(grep -iE '\[(FAIL|ERROR|CRIT|CRITICAL|FALLO|WARN|WARNING|ADVERTENCIA)\]' "$out" | tr -d '0-9' | sort | sha256sum | cut -c1-16)
prev_sig=""; prev_ts=0
[ -f "$state" ] && read -r prev_sig prev_ts <"$state"
now=$(date +%s)

if [ "$status" = ok ]; then
  rm -f "$state"
  exit "$rc"
fi
if [ "$sig" = "$prev_sig" ] && [ $((now - prev_ts)) -lt $((repeat * 3600)) ]; then
  echo "  (mismo problema ya reportado, se omite)"
  exit "$rc"
fi

delivered=0
if [ "$use_sentry" = 1 ]; then
  "$SENTRY" --name "$name" --file "$out" --lines 200 && delivered=1
fi
if [ "$use_ticket" = 1 ] && [ "$status" = fail ]; then
  "$TICKET" --name "$name" --file "$out" --category "$category" && delivered=1
fi
[ "$delivered" = 1 ] && echo "$sig $now" >"$state"
exit "$rc"
