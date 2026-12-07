#!/usr/bin/env bash
# Despliega el relay Sentry -> Resend detrás de Caddy con HTTPS automático.
# Uso (en el droplet, dentro de /opt/sentry-resend-alerts):
#   ./deploy.sh alertas.tudominio.com
set -euo pipefail

DOMAIN="${1:-}"
SERVER_IP="${SERVER_IP:-159.65.222.206}"
CADDYFILE="${CADDYFILE:-/opt/caddy/Caddyfile}"

[ -n "$DOMAIN" ] || { echo "Uso: $0 alertas.tudominio.com"; exit 1; }
[ -f .env ] || { echo "Falta .env (copia .env.example y complétalo)"; exit 1; }

# 1. DNS: el dominio debe apuntar al droplet para que Let's Encrypt emita el certificado
RESOLVED="$(getent hosts "$DOMAIN" | awk '{print $1}' | head -n1 || true)"
if [ "$RESOLVED" != "$SERVER_IP" ]; then
  echo "⚠ $DOMAIN resuelve a '${RESOLVED:-nada}', se esperaba $SERVER_IP."
  echo "  Crea el registro DNS A  $DOMAIN -> $SERVER_IP y espera la propagación."
  exit 1
fi

# 2. Levantar el servicio
docker compose up -d --build

# 3. Añadir el bloque a Caddy (idempotente)
if [ -f "$CADDYFILE" ] && ! grep -q "^$DOMAIN" "$CADDYFILE"; then
  cp "$CADDYFILE" "$CADDYFILE.bak.$(date +%s)"
  printf '\n%s {\n    reverse_proxy 127.0.0.1:8011\n}\n' "$DOMAIN" >> "$CADDYFILE"
  echo "Bloque añadido a $CADDYFILE"
elif [ ! -f "$CADDYFILE" ]; then
  echo "No encontré $CADDYFILE: añade manualmente el bloque de Caddyfile.snippet."
  exit 1
fi

# 4. Recargar Caddy (contenedor o servicio del sistema)
if docker ps --format '{{.Names}}' | grep -qx caddy; then
  docker exec caddy caddy reload --config /etc/caddy/Caddyfile \
    || docker restart caddy
else
  systemctl reload caddy
fi

# 5. Verificación
sleep 5
echo "Probando https://$DOMAIN/health ..."
curl -fsS "https://$DOMAIN/health" && echo && echo "✔ Listo. Webhook: https://$DOMAIN/webhook/sentry"
