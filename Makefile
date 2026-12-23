# SentinelOps developer shortcuts. Requires: Python 3.12+, Node 22+, uv (optional), Docker (optional).
SHELL := /bin/sh
BACKEND := backend
FRONTEND := frontend
PY := $(BACKEND)/.venv/bin/python
PIP := $(BACKEND)/.venv/bin/pip
ifeq ($(OS),Windows_NT)
PY := $(BACKEND)/.venv/Scripts/python.exe
PIP := $(BACKEND)/.venv/Scripts/pip.exe
endif

.PHONY: help install backend-install frontend-install migrate seed run-api run-web test test-backend test-frontend lint lint-backend lint-frontend build compose-up compose-down compose-seed

help:
	@echo "SentinelOps targets:"
	@echo "  install          Create backend venv + install backend and frontend dependencies"
	@echo "  migrate          Run alembic upgrade head against DATABASE_URL"
	@echo "  seed             Seed demo data (50 assets, 300 findings, alerts, logs)"
	@echo "  run-api          Start FastAPI on http://127.0.0.1:8000"
	@echo "  run-web          Start Next.js on http://127.0.0.1:3000"
	@echo "  test             Run backend pytest and frontend vitest"
	@echo "  lint             Run ruff and eslint"
	@echo "  build            Build frontend production bundle"
	@echo "  compose-up       docker compose up --build"
	@echo "  compose-down     docker compose down"
	@echo "  compose-seed     Seed the compose stack"

install: backend-install frontend-install

backend-install:
	cd $(BACKEND) && python -m venv .venv && $(PIP) install -e ".[dev]"

frontend-install:
	cd $(FRONTEND) && npm ci

migrate:
	cd $(BACKEND) && $(PY) -m alembic upgrade head

seed:
	cd $(BACKEND) && $(PY) scripts/seed_demo.py --with-alerts --reset

run-api:
	cd $(BACKEND) && $(PY) -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

run-web:
	cd $(FRONTEND) && npm run dev

test: test-backend test-frontend

test-backend:
	cd $(BACKEND) && $(PY) -m pytest

test-frontend:
	cd $(FRONTEND) && npm test

lint: lint-backend lint-frontend

lint-backend:
	cd $(BACKEND) && $(PY) -m ruff check app tests scripts

lint-frontend:
	cd $(FRONTEND) && npm run lint

build:
	cd $(FRONTEND) && npm run build

compose-up:
	docker compose up --build -d

compose-down:
	docker compose down

compose-seed:
	docker compose exec api python scripts/seed_demo.py --with-alerts --reset
