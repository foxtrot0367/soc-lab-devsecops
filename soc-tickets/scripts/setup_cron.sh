#!/bin/bash
# Registra cron jobs del sistema que disparan webhooks SOC
# Uso: bash scripts/setup_cron.sh

SECRET=$(grep SECRET_KEY .env | cut -d= -f2)
API="http://localhost:8001/api/webhooks/trigger"
CURL="curl -sf -X POST -H 'Content-Type: application/json' -H 'X-Webhook-Secret: $SECRET' -d '{}'"

echo "Instalando cron jobs para SOC Ticket System..."

# Genera el bloque cron
CRON_BLOCK=$(cat <<EOF
# ── SOC Ticket System ────────────────────────────────────────
# Health check cada minuto
* * * * *  $CURL $API/health_check >> /tmp/soc_cron.log 2>&1
# SLA breach check cada 5 minutos
*/5 * * * *  $CURL $API/sla_check >> /tmp/soc_cron.log 2>&1
# Auto-escalate críticos sin asignar cada 10 minutos
*/10 * * * *  $CURL $API/auto_escalate >> /tmp/soc_cron.log 2>&1
# Reporte diario a las 8am UTC
0 8 * * *  $CURL $API/daily_report >> /tmp/soc_cron.log 2>&1
# ─────────────────────────────────────────────────────────────
EOF
)

# Agrega al crontab si no existe
(crontab -l 2>/dev/null | grep -v "SOC Ticket System" | grep -v "$API"; echo "$CRON_BLOCK") | crontab -

echo "✓ Cron jobs registrados."
echo ""
echo "Ver crontab activo:"
echo "  crontab -l"
echo ""
echo "Ver logs de ejecución:"
echo "  tail -f /tmp/soc_cron.log"
echo ""
echo "Disparar manualmente:"
echo "  curl -X POST http://localhost:8001/api/webhooks/trigger/sla_check \\"
echo "    -H 'X-Webhook-Secret: $SECRET'"
