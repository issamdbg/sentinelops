# Phase 8 — Dockerization & Live Deployment

**Goal:** Hardened containers + a public HTTPS URL recruiters can click.

## 8.1 Dockerfiles (multi-stage, non-root, minimal)

Backend (`backend/Dockerfile`): `python:3.12-slim` → pip install into venv → copy app → `USER 1000` → `HEALTHCHECK /health` → uvicorn (2 workers). Final image excludes build tooling.

Frontend (`frontend/Dockerfile`): `node:22-alpine` build stage (`next build`) → runtime stage copying `.next/standalone` (add `output: 'standalone'` to next.config) → `USER 1000`.

## 8.2 docker-compose.yml (local stack)

```yaml
services:
  db:
    image: postgres:18
    environment: [POSTGRES_DB=sentinelops, POSTGRES_PASSWORD=${DB_PASSWORD}]
    volumes: [pgdata:/var/lib/postgresql/data]
    healthcheck: { test: ["CMD-SHELL", "pg_isready -U postgres"], interval: 10s }
  redis:
    image: redis:8
  api:
    build: ../backend
    env_file: ../.env
    depends_on: { db: { condition: service_healthy } }
    ports: ["8000:8000"]
  web:
    build: ../frontend
    environment: [NEXT_PUBLIC_API_URL=http://localhost:8000]
    ports: ["3000:3000"]
volumes: { pgdata: {} }
```

## 8.3 Hardening Checklist (verify each)

- [ ] Containers run as non-root (`docker exec <c> whoami` → uid 1000).
- [ ] `docker scan`/Trivy image scan: zero HIGH/CRITICAL on final images.
- [ ] No secrets baked into images (`trivy image --scanners secret`).
- [ ] `docker-compose` network: DB/Redis not port-mapped to host in prod compose (internal network only).
- [ ] Uvicorn behind reverse proxy (Caddy on Fly, or Vercel for frontend): HTTPS enforced, HSTS on.
- [ ] CSP nonce-based headers applied in Next.js `middleware.ts` (Phase 4) verified with securityheaders.com → grade A.

## 8.4 Deployment (pick one; all have free tiers)

| Option | How |
|---|---|
| **Railway** (easiest) | Deploy repo → add Postgres + Redis plugins → set env vars → domain auto-HTTPS |
| **Fly.io** | `fly launch` per service; Postgres via fly managed; `fly deploy` in CI |
| **VPS** | compose + Caddy reverse proxy + UFW (only 80/443) + SSH keys |

Seed demo data on the deployed instance (`scripts/seed_demo.py`) and add a **demo login** (viewer role only, clearly labeled) to the README.

## Acceptance Criteria

- [ ] `docker compose up --build` boots full stack on a clean machine from README instructions alone.
- [ ] Both images < 400 MB (backend) / < 300 MB (frontend).
- [ ] Public URL live: login with demo account works; `/docs` reachable; audit verify endpoint passes.
- [ ] securityheaders.com grade A on the frontend domain (screenshot).
- [ ] Deploy pipeline (Phase 7.3) runs green on a version tag.

## Test Commands

```bash
docker compose -f docker/docker-compose.yml up --build -d
docker compose exec api curl -f http://localhost:8000/health
trivy image sentinelops-api:latest --severity HIGH,CRITICAL
```
