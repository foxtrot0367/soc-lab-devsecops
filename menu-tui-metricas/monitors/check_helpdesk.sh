#!/usr/bin/env bash
# Salud de la mesa de ayuda: API viva, scheduler corriendo, outbox sin fallos y tickets fuera de SLA.
PSQL='docker exec -i docker-postgres-1 sh -c "psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -At"'
q() { echo "$1" | eval "$PSQL" 2>/dev/null; }

code=$(curl -s -o /dev/null -m 10 -w '%{http_code}' http://127.0.0.1:8001/api/tickets)
if [ "$code" = 000 ] || [ "$code" -ge 500 ]; then echo "[FAIL] API de la mesa de ayuda responde HTTP $code"
else echo "[OK] API de la mesa de ayuda viva (HTTP $code)"; fi

last=$(docker logs --since 5m docker-api-1 2>&1 | grep -c job_deliver_notifications_done)
if [ "$last" -ge 1 ]; then echo "[OK] Scheduler activo (${last} ejecuciones en 5 min)"
else echo "[FAIL] El scheduler no ejecutó deliver_notifications en 5 min"; fi

failed=$(q "select count(*) from notification_outbox where status='failed'")
pending=$(q "select count(*) from notification_outbox where status='pending' and created_at < now() - interval '15 minutes'")
if [ -z "$failed" ]; then echo "[FAIL] No se pudo consultar la base de datos de la mesa de ayuda"
else
  [ "$failed" -gt 0 ]  && echo "[WARN] ${failed} notificaciones en estado failed" || echo "[OK] Outbox sin fallos"
  [ "$pending" -gt 0 ] && echo "[WARN] ${pending} notificaciones pendientes hace más de 15 min" || echo "[OK] Outbox sin atrasos"
  late=$(q "select count(*) from tickets where sla_deadline < now() and status in ('OPEN','IN_PROGRESS','ESCALATED') and sla_paused_at is null")
  [ "${late:-0}" -gt 0 ] && echo "[WARN] ${late} tickets abiertos con el SLA vencido" || echo "[OK] Sin tickets con SLA vencido"
fi
