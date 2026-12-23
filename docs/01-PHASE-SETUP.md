# Implementation Notes 01 — Repository Layout, Tooling & Configuration

> Kept under the original `01-PHASE-SETUP.md` filename for link stability; this document describes what is implemented in the repository today.

## 1. Repository layout

```
sentinelops/
├── backend/            FastAPI application, Alembic migrations, scripts, tests
├── frontend/           Next.js 16 dashboard, components, lib, tests
├── docs/               Overview, implementation notes, threat model
├── .github/            workflows (ci.yml, security-weekly.yml), dependabot.yml, PR template
├── docker-compose.yml  PostgreSQL 18 + Redis 8 + api + web
├── .env.example        documented environment variables
├── .gitleaks.toml      secret-scanning allow-list for docs/tests
├── .trivyignore        audited vulnerability exceptions (none currently)
├── Makefile            developer shortcuts
├── .editorconfig       formatting rules (4 spaces Python, 2 spaces TS/JSON, tabs in Makefile)
├── .gitignore          Python, Node/Next.js, env, runtime artefacts
└── LICENSE             MIT (c) 2026 ISSAM (issamdbg)
```

Excluded from version control: `.venv/`, `node_modules/`, `.next/`, `__pycache__/`, `.pytest_cache/`, `.ruff_cache/`, SQLite files, coverage output, `.env` (only `.env.example` is tracked).

## 2. Toolchain versions

| Tool | Version used locally | Notes |
|---|---|---|
| Python | 3.12+ (tested on 3.12/3.13) | Backend `requires-python = ">=3.12"` |
| uv | optional | Used to generate `backend/requirements.txt` |
| Node.js / npm | Node 22+ (tested on 24) | Frontend builds on Node 22 in CI |
| PostgreSQL | 18 (Docker Compose + CI service) | SQLite via `aiosqlite` for local dev/tests |
| Redis | 8 (Docker Compose + CI service) | `REDIS_URL=memory://` forces in-process limiter |
| Docker | Compose v2 | CLI available locally; image builds are validated in CI |

## 3. Environment variables

All backend settings are read from environment variables or `.env` (`pydantic-settings`, `backend/app/config.py`). `.env.example` documents each one:

| Variable | Default | Purpose |
|---|---|---|
| `ENVIRONMENT` | `development` | `production` enables strict JWT secret validation and HSTS |
| `DATABASE_URL` | `sqlite+aiosqlite:///./sentinelops.db` | Async SQLAlchemy URL (PostgreSQL example in `.env.example`) |
| `REDIS_URL` | `redis://localhost:6379/0` | Rate limiter backend; `memory://` for in-process fallback |
| `JWT_SECRET` | weak dev placeholder | HS256 signing key; production requires ≥32 chars and rejects weak markers |
| `JWT_ACCESS_TTL_MIN` | `15` | Access token lifetime (minutes) |
| `JWT_REFRESH_TTL_DAYS` | `7` | Refresh token lifetime (days) |
| `MFA_TOKEN_TTL_SEC` | `300` | MFA challenge token lifetime |
| `CORS_ORIGINS` | `http://localhost:3000` | Comma-separated browser origins |
| `RATE_LIMIT_PER_MIN` | `100` | Authenticated API requests per minute per IP/user |
| `LOGIN_RATE_LIMIT_PER_MIN` | `5` | Login attempts per minute per IP |
| `LOGIN_RATE_LIMIT_PER_HOUR` | `15` | Login attempts per hour per account |
| `ASSET_KEY_RATE_LIMIT_PER_MIN` | `500` | Log batch requests per minute per asset key |
| `MAX_BODY_BYTES` | `5242880` | Request body size cap (5 MB) |
| `MAX_LOG_BATCH_EVENTS` | `5000` | Maximum events per `POST /logs/batch` |
| `ALERT_DEDUP_MINUTES` | `30` | Alert deduplication window |
| `AUTO_CREATE_TABLES` | `true` | Create tables at startup when migrations are not used; set `false` in Compose/CI |
| `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` | `sentinelops` / dev password / `sentinelops` | Compose PostgreSQL credentials |
| `NEXT_PUBLIC_API_URL` | `http://localhost:8000` | Browser-facing API base URL (inlined at frontend build time) |

## 4. Setup commands

**Backend (local)**

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate    Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

# Zero-dependency local mode (SQLite + in-process limiter):
export DATABASE_URL="sqlite+aiosqlite:///./sentinelops.db"
export REDIS_URL="memory://"

alembic upgrade head
python scripts/seed_demo.py --with-alerts --reset
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Frontend (local)**

```bash
cd frontend
cp .env.example .env.local
npm ci
npm run dev
```

**Makefile shortcuts** (POSIX shell; on Windows use the raw commands or Git Bash): `make install`, `make migrate`, `make seed`, `make run-api`, `make run-web`, `make test`, `make lint`, `make build`, `make compose-up`, `make compose-down`, `make compose-seed`.

## 5. Code quality configuration

- **Ruff** (`backend/pyproject.toml`): line length 110, rules `E, F, I, B, UP`, ignores `B008` (FastAPI dependency idiom), `UP037/UP042/UP046` (Pydantic/typing compatibility); migrations excluded; tests and scripts exempt from line length.
- **pytest**: `asyncio_mode = "auto"`, testpaths `tests`, branch coverage over `app` with `pragma: no cover` and `TYPE_CHECKING` exclusions.
- **Pinned runtime requirements**: `backend/requirements.txt` is compiled from `pyproject.toml` with `uv pip compile --python-version 3.12 --no-header --no-annotate --no-emit-package sentinelops-backend -o requirements.txt`; it is the input to `pip-audit` in CI.
- **EditorConfig** enforces LF, UTF-8, final newline and per-language indentation.

## 6. Current status

- `ruff check app tests scripts` → clean.
- `pytest` → 53 passing, 1 environment-gated skip (PostgreSQL app-role audit grant check), ~81% branch-aware coverage.
- `alembic upgrade head → downgrade base → upgrade head` verified on SQLite locally and on PostgreSQL 18 in CI.
- `scripts/seed_demo.py --with-alerts --reset` verified locally (SQLite) and in CI (PostgreSQL 18).
- Frontend `npm run lint`, `npm run typecheck`, `npm test` (25 tests) and `npm run build` → all clean/passing.
- PostgreSQL 18 + Redis 8 migrations, seed and smoke test, plus Docker image builds, run in GitHub Actions (`.github/workflows/ci.yml`).
