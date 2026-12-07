.PHONY: help setup infra migrate test create-user api cli seed docker-build deploy deploy-down deploy-logs

help:
	@echo ""
	@echo "  SOC Ticket System"
	@echo "  ─────────────────────────────────────────"
	@echo "  make setup      Install Python dependencies"
	@echo "  make infra      Start PostgreSQL + ELK (Docker)"
	@echo "  make migrate    Apply database migrations (Alembic)"
	@echo "  make api        Start FastHTML web + REST API (port 8001)"
	@echo "  make cli        Start Textual TUI"
	@echo "  make seed       Seed sample security tickets"
	@echo "  make mobile     Install React Native deps (Expo)"
	@echo "  make down       Stop all Docker services"
	@echo ""

setup:
	python -m venv .venv
	.venv/bin/pip install -r requirements-dev.txt
	cp -n .env.example .env || true
	@echo "\n✓ Edit .env: set JWT_SECRET (openssl rand -hex 32) and OPENAI_API_KEY"
	@echo "  Then: make infra, make migrate, make create-user ARGS='--username admin ...'"

infra:
	cd docker && docker compose up -d
	@echo "Waiting for services..."
	@sleep 5
	@echo "✓ PostgreSQL → localhost:5432"
	@echo "✓ Elasticsearch → localhost:9200"
	@echo "✓ Kibana → http://localhost:5601"

migrate:
	.venv/bin/alembic upgrade head

test:
	.venv/bin/python -m pytest

create-user:
	@echo "Uso: make create-user ARGS='--username admin --email admin@example.com --full-name Admin --role ADMIN'"
	.venv/bin/python scripts/create_user.py $(ARGS)

api:
	.venv/bin/python -m api.main

cli:
	.venv/bin/python -m cli.app

seed:
	.venv/bin/python scripts/seed.py

mobile:
	cd mobile && npm install

down:
	cd docker && docker compose down

docker-build:
	docker build -t acma-mesa-de-ayuda:latest .

deploy:
	docker compose -f docker/docker-compose.prod.yml --env-file .env up -d --build

deploy-down:
	docker compose -f docker/docker-compose.prod.yml --env-file .env down

deploy-logs:
	docker compose -f docker/docker-compose.prod.yml --env-file .env logs -f api
