# Implementation Notes 08 — Containers & Deployment

> Describes the Dockerfiles and Compose stack in the repository. There is **no hosted demo instance** and **no automated deployment workflow**; image builds are validated in CI, and deployment is left to the operator.

## 1. Images

### Backend — `backend/Dockerfile`

Multi-stage build on `python:3.12-slim`:

1. **builder** copies `pyproject.toml`, `README.md`, `app/` and runs `pip wheel --wheel-dir /wheels .`
2. **runtime** creates group/user `sentinel` (uid/gid **1000**), installs only the built wheels, copies `alembic.ini`, `alembic/`, `scripts/` and `app/`, and switches to `USER 1000:1000`.
3. `HEALTHCHECK` (every 30 s) calls `http://127.0.0.1:8000/health` with Python's `urllib`.
4. `CMD` runs `alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --workers 2`.

`backend/.dockerignore` excludes `.venv`, caches, coverage, `*.db`, `.env*`, tests and `.git`.

### Frontend — `frontend/Dockerfile`

Multi-stage build on `node:22-alpine`: dependency install → `next build` with the `NEXT_PUBLIC_API_URL` build argument (Next inlines `NEXT_PUBLIC_*` at build time) → minimal runtime image copying the Next.js **standalone** output (`output: "standalone"` in `next.config.ts`) and static assets, running as a non-root `nextjs` user (uid/gid 1001). `frontend/.dockerignore` excludes `node_modules`, `.next`, coverage, env files and `.git`.

## 2. `docker-compose.yml`

```bash
cp .env.example .env        # required: Compose interpolates JWT_SECRET (fails fast if unset)
docker compose up --build -d
docker compose exec api python scripts/seed_demo.py --with-alerts --reset
```

| Service | Image / build | Ports | Notes |
|---|---|---|---|
| `db` | `postgres:18-alpine` | none published | `pgdata` volume at `/var/lib/postgresql`, `pg_isready` healthcheck, `no-new-privileges` |
| `redis` | `redis:8-alpine` | none published | AOF + periodic save to `redisdata`, `redis-cli ping` healthcheck, `no-new-privileges` |
| `api` | build `./backend` | `127.0.0.1:8000:8000` | Waits for healthy `db` + `redis`; `AUTO_CREATE_TABLES=false`; runs migrations on start; `read_only: true` with `tmpfs /tmp`; `no-new-privileges` |
| `web` | build `./frontend` (arg `NEXT_PUBLIC_API_URL`) | `127.0.0.1:3000:3000` | Waits for healthy `api`; `NODE_ENV=production`; `read_only: true` with `tmpfs /tmp` and `/app/.next/cache`; `no-new-privileges` |

Key environment wiring:

- `DATABASE_URL=postgresql+psycopg://<user>:<password>@db:5432/<db>` built from `POSTGRES_USER` / `POSTGRES_PASSWORD` / `POSTGRES_DB` (dev defaults in `.env.example`).
- `REDIS_URL=redis://redis:6379/0`.
- `JWT_SECRET: ${JWT_SECRET:?Set JWT_SECRET in .env (see .env.example)}` — Compose refuses to start if unset; `.env.example` contains an intentionally weak dev placeholder that `Settings` rejects when `ENVIRONMENT=production`.
- `CORS_ORIGINS` defaults to `http://localhost:3000`; set it to your public dashboard origin in production.
- `NEXT_PUBLIC_API_URL` is used both as the frontend build arg and runtime env; in production point it at the API's public HTTPS origin and put both services behind a TLS reverse proxy.

Both database services are internal to the Compose network and are never published on the host. The app ports bind to `127.0.0.1` so they are not directly reachable from other machines.

## 3. Production checklist (operator responsibilities)

- [ ] Set `ENVIRONMENT=production` and a strong `JWT_SECRET` (`openssl rand -hex 48`). The API refuses weak/short production secrets.
- [ ] Change `POSTGRES_PASSWORD`; consider adding Redis authentication and restricting the internal network. Do not publish PostgreSQL/Redis ports.
- [ ] Terminate TLS in front of `web` and `api` (Caddy, nginx, Traefik or a cloud load balancer), enable HSTS (the API emits it in production), and enforce a request body limit at the proxy (the API middleware checks `Content-Length`, chunked bodies rely on the edge).
- [ ] Configure uvicorn `--forwarded-allow-ips` (or the proxy) so `request.client.host` reflects the real client for audit rows and per-IP rate limits. The container command already passes `--proxy-headers`.
- [ ] Do **not** run `scripts/seed_demo.py` in production. Create the first admin with `POST /api/v1/auth/bootstrap` (works once while zero users exist) and add other users via `POST /api/v1/users`.
- [ ] Provision a non-owner PostgreSQL application role and apply the audit grants documented in `backend/alembic/versions/20261223_0001_initial_schema.py`:

  ```sql
  REVOKE UPDATE, DELETE ON audit_events FROM sentinel_app;
  GRANT SELECT, INSERT ON audit_events TO sentinel_app;
  GRANT USAGE, SELECT ON SEQUENCE audit_events_id_seq TO sentinel_app;
  ```

  The default Compose stack connects as the database owner, so this grant is not enforced until you create and configure that role.
- [ ] Set up PostgreSQL backups and test restore; the Compose volumes `pgdata` / `redisdata` are local only.
- [ ] Keep Redis reachable for strict global rate limits; if Redis fails, the limiter falls back to per-process memory for 30 seconds at a time.
- [ ] Review the residual risks in [`THREAT_MODEL.md`](THREAT_MODEL.md) §5 (refresh token storage, WebSocket token in URL, per-process WebSocket broadcaster with 2 uvicorn workers, audit chain anchoring).

## 4. Deployment options

No provider-specific manifests are included. The Compose stack runs on any single Linux host with Docker Engine + Compose v2. Common patterns:

| Option | Outline |
|---|---|
| **VPS** | Install Docker, clone the repo, `.env` with production values, `docker compose up -d --build`, Caddy/nginx on 80/443 reverse-proxying `127.0.0.1:3000` and `127.0.0.1:8000`, UFW allowing only 22/80/443. |
| **Managed container host** (Fly.io, Railway, etc.) | Provision managed PostgreSQL 18 + Redis 8, deploy the two images separately, set env vars and `CORS_ORIGINS`/`NEXT_PUBLIC_API_URL` to the public origins, run `alembic upgrade head` as a release step (the API image also does this on start). |

For a portfolio demo, running Compose locally is the supported path; a public instance would need its own rate-limit, abuse-monitoring and data-hygiene plan (see T12 in the threat model).

## 5. Hardening summary

| Control | Where |
|---|---|
| Non-root runtime users (backend uid/gid 1000; frontend uid/gid 1001) | `backend/Dockerfile`, `frontend/Dockerfile` |
| Multi-stage builds; build tooling excluded from runtime images | both Dockerfiles |
| Read-only root filesystem + `tmpfs /tmp` for `api` and `web` (plus `/app/.next/cache` for `web`) | `docker-compose.yml` |
| `no-new-privileges:true` on all four services | `docker-compose.yml` |
| Database/cache ports unpublished; app ports bound to `127.0.0.1` | `docker-compose.yml` |
| Mandatory `JWT_SECRET` interpolation; production secret validation | `docker-compose.yml`, `backend/app/config.py` |
| Healthchecks for `db`, `redis` (Compose) and `api` (Dockerfile) | `docker-compose.yml`, `backend/Dockerfile` |
| No secrets in images; `.env*` excluded from build contexts | `backend/.dockerignore`, `frontend/.dockerignore` |
| Reproducible builds verified in CI | `.github/workflows/ci.yml` `containers` job |

## 6. Verification status

- Backend and frontend Docker images are built by the CI `containers` job on every push/PR.
- The authoring machine had the Docker CLI but no running daemon, so `docker compose up` was not executed locally for this snapshot; Compose YAML was validated with a YAML parser and reviewed against both Dockerfiles.
- PostgreSQL 18 + Redis 8 behaviour (migrations, seed, smoke test) is exercised in the CI `backend` job with the same service images.
