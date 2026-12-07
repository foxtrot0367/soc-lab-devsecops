#!/usr/bin/env bash
# Cada contenedor esperado debe existir, estar corriendo y (si tiene healthcheck) estar healthy.
EXPECTED=${EXPECTED:-"caddy docker-postgres-1 docker-api-1 sentry-resend vulnerablespace"}

if ! docker info >/dev/null 2>&1; then
  echo "[FAIL] El demonio de Docker no responde"
  exit 0
fi

for c in $EXPECTED; do
  info=$(docker inspect --format '{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}|{{.RestartCount}}' "$c" 2>/dev/null)
  if [ -z "$info" ]; then echo "[FAIL] Contenedor $c no existe"; continue; fi
  IFS='|' read -r state health restarts <<<"$info"
  if   [ "$state" != running ];                       then echo "[FAIL] Contenedor $c en estado $state"
  elif [ "$health" = unhealthy ];                     then echo "[FAIL] Contenedor $c unhealthy"
  elif [ "$health" = starting ];                      then echo "[WARN] Contenedor $c aún en arranque (healthcheck)"
  else echo "[OK] Contenedor $c $state (health=$health, reinicios=$restarts)"; fi
done
