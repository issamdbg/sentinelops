# Phase 1 — Repository & Toolchain Setup

**Goal:** A working skeleton repo with toolchains installed, quality gates configured, and first commit pushed.

## Tasks

1. **Create repo** `sentinelops` on GitHub (public). Clone locally.
2. **Create directory structure** exactly as in README layout (empty dirs get `.gitkeep`).
3. **Root tooling:**
   - `.gitignore` (Python + Node + .env + venv + node_modules + *.env*).
   - `LICENSE` (MIT).
   - `editorconfig`, `Makefile` with targets: `install`, `lint`, `test`, `run-dev`.
   - `.env.example` with all required vars documented (see below).
4. **Backend skeleton:**
   - `python3.12 -m venv .venv` → `pip install fastapi uvicorn[standard] sqlalchemy alembic psycopg[binary] pydantic-settings pyjwt argon2-cffi redis httpx pytest pytest-cov ruff`
   - `backend/pyproject.toml` with ruff + pytest config.
   - `backend/app/main.py` returning `{"status": "ok"}` on `/health`.
5. **Frontend skeleton:**
   - `npx create-next-app@16 frontend --typescript --app --tailwind --eslint`
   - Clean boilerplate; add `lib/api-client.ts` stub with typed `fetch` wrapper reading `NEXT_PUBLIC_API_URL`.
6. **Git hooks:** `pre-commit` with `ruff format`, `ruff check`, `gitleaks protect --staged` (install `pre-commit install`).
7. **Push** first commit: `chore: project scaffold`.

## Environment Variables (`.env.example`)

```
DATABASE_URL=postgresql+psycopg://sentinel:sentinel@localhost:5432/sentinelops
REDIS_URL=redis://localhost:6379/0
JWT_SECRET=change-me-64-random-hex-chars
JWT_ACCESS_TTL_MIN=15
JWT_REFRESH_TTL_DAYS=7
CORS_ORIGINS=http://localhost:3000
NEXT_PUBLIC_API_URL=http://localhost:8000
```

## Acceptance Criteria (agent: verify each with the command)

- [ ] `make install` completes without errors (backend venv + `npm ci` in frontend).
- [ ] `cd backend && uvicorn app.main:app --reload` serves `GET /health` → `{"status":"ok"}`.
- [ ] `cd frontend && npm run dev` serves Next.js welcome page on :3000.
- [ ] `ruff check backend/` passes with zero findings.
- [ ] `npm run lint` (frontend) passes.
- [ ] `pre-commit run --all-files` passes (gitleaks detects no secrets).
- [ ] Repo on GitHub shows the README rendered with the architecture diagram.

## Test Commands

```bash
cd backend && python -m pytest tests/test_health.py -q   # trivial smoke test: assert /health 200
cd frontend && npm run lint
pre-commit run --all-files
```
