#!/usr/bin/env bash
# Volcado diario de la base de la mesa de ayuda (docker-postgres-1) con verificación y retención.
set -o pipefail
DIR=${DIR:-/var/backups/soar_lite}
KEEP_DAYS=${KEEP_DAYS:-7}
MIN_FREE_MB=${MIN_FREE_MB:-300}

mkdir -p "$DIR"
free_mb=$(df -Pm "$DIR" | awk 'NR==2{print $4}')
if [ "$free_mb" -lt "$MIN_FREE_MB" ]; then
  echo "[FAIL] Solo ${free_mb} MB libres en $DIR (mínimo ${MIN_FREE_MB} MB): respaldo omitido"
  exit 1
fi

file="$DIR/pg_helpdesk_$(date +%Y%m%d_%H%M%S).sql.gz"
if ! docker exec docker-postgres-1 sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip >"$file"; then
  echo "[FAIL] pg_dump falló"; rm -f "$file"; exit 1
fi
size=$(stat -c %s "$file")
if [ "$size" -lt 1024 ] || ! gzip -t "$file"; then
  echo "[FAIL] Volcado inválido (${size} bytes)"; rm -f "$file"; exit 1
fi
(cd "$DIR" && sha256sum "$(basename "$file")" >"$(basename "$file").sha256")
echo "[OK] Respaldo $(basename "$file") (${size} bytes) verificado"

find "$DIR" -type f -name 'pg_helpdesk_*' -mtime +"$KEEP_DAYS" -delete
echo "[OK] Retención aplicada (${KEEP_DAYS} días)"
