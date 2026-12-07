#!/usr/bin/env bash
# Vigencia del certificado que sirve Caddy en 127.0.0.1:443 para cada dominio del Caddyfile.
CADDYFILE=${CADDYFILE:-/opt/caddy/Caddyfile}
WARN_DAYS=${WARN_DAYS:-14}; FAIL_DAYS=${FAIL_DAYS:-5}

domains=${DOMAINS:-$(grep -E '^[A-Za-z0-9*.:, -]+\{\s*$' "$CADDYFILE" | sed 's/{//' | tr ',' '\n' | tr -d ' \t' | grep -v '^:' | sort -u)}
[ -n "$domains" ] || { echo "[WARN] No se encontraron dominios en $CADDYFILE"; exit 0; }

for d in $domains; do
  end=$(echo | timeout 15 openssl s_client -servername "$d" -connect 127.0.0.1:443 2>/dev/null | openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2)
  if [ -z "$end" ]; then echo "[FAIL] $d: no se pudo leer el certificado"; continue; fi
  days=$(( ( $(date -d "$end" +%s) - $(date +%s) ) / 86400 ))
  if   [ "$days" -lt "$FAIL_DAYS" ]; then echo "[FAIL] $d: certificado vence en ${days} días ($end)"
  elif [ "$days" -lt "$WARN_DAYS" ]; then echo "[WARN] $d: certificado vence en ${days} días ($end)"
  else echo "[OK] $d: certificado vigente ${days} días"; fi
done
