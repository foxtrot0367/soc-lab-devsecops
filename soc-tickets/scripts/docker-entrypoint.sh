#!/bin/sh
# Aplica las migraciones y arranca el comando (por defecto, la API).
# SKIP_MIGRATIONS=1 lo omite (por ejemplo en réplicas que no deben migrar).
set -e

if [ "${SKIP_MIGRATIONS:-0}" != "1" ]; then
    alembic upgrade head
fi

exec "$@"
