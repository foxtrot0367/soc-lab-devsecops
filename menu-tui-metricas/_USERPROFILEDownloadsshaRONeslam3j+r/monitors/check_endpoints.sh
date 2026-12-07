#!/usr/bin/env bash
# Disponibilidad HTTPS de cada dominio (resuelto a este servidor, sin pasar por Cloudflare) y de los servicios internos.
CADDYFILE=${CADDYFILE:-/opt/caddy/Caddyfile}
SLOW=${SLOW:-5}

domains=${DOMAINS:-$(grep -E '^[A-Za-z0-9*.:, -]+\{\s*$' "$CADDYFILE" | sed 's/{//' | tr ',' '\n' | tr -d ' \t' | grep -v '^:' | sort -u)}

probe() { # etiqueta, args de curl...
  local label="$1"; shift
  local out code t
  out=$(curl -s -o /dev/null -m 15 -w '%{http_code} %{time_total}' "$@") || out="000 0"
  code=${out% *}; t=${out#* }
  if   [ "$code" = 000 ] || [ "$code" -ge 500 ]; then echo "[FAIL] $label respondió HTTP $code"
  elif [ "${t%.*}" -ge "$SLOW" ];                 then echo "[WARN] $label lento: ${t}s (HTTP $code)"
  else echo "[OK] $label HTTP $code en ${t}s"; fi
}

for d in $domains; do
  probe "https://$d" --resolve "$d:443:127.0.0.1" "https://$d/"
done
probe "mesa de ayuda (127.0.0.1:8001)" http://127.0.0.1:8001/
probe "relay sentry-resend (127.0.0.1:8011)" http://127.0.0.1:8011/health
