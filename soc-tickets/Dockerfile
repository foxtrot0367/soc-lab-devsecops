# ── Etapa 1: dependencias ─────────────────────────────────────────────────────
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends gcc libpq-dev \
    && rm -rf /var/lib/apt/lists/*

RUN python -m venv /opt/venv
COPY requirements.txt .
RUN /opt/venv/bin/pip install -r requirements.txt

# ── Etapa 2: imagen final ─────────────────────────────────────────────────────
FROM python:3.12-slim

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update && apt-get install -y --no-install-recommends libpq5 curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin soc

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY --chown=soc:soc . .

# El volumen de adjuntos hereda este dueño al crearse vacío
RUN mkdir -p /app/data/attachments && chown -R soc:soc /app/data \
    && chmod +x /app/scripts/docker-entrypoint.sh

USER soc
EXPOSE 8001

HEALTHCHECK --interval=20s --timeout=10s --start-period=30s --retries=5 \
    CMD curl -sf http://localhost:8001/api/metrics/health || exit 1

ENTRYPOINT ["/app/scripts/docker-entrypoint.sh"]
CMD ["python", "-m", "api.main"]
