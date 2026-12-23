# SentinelOps — Secure Vulnerability & Log Analysis Platform

> **Defensive security platform (self-hosted "mini SIEM") for small security teams.**
> Register internal assets, ingest your own vulnerability scanner output and application logs, triage findings against SLA targets, and watch rule-based alerts stream in live — behind multi-factor authentication, role-based access control and a hash-chained audit trail.

[![CI](https://github.com/issamdbg/sentinelops/actions/workflows/ci.yml/badge.svg)](https://github.com/issamdbg/sentinelops/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3776AB?logo=python&logoColor=white)](backend/pyproject.toml)
[![Next.js 16](https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs&logoColor=white)](frontend/package.json)
[![OWASP Top 10:2025](https://img.shields.io/badge/OWASP-Top%2010%3A2025-000000?logo=owasp&logoColor=white)](docs/THREAT_MODEL.md)
[![Security scans](https://github.com/issamdbg/sentinelops/actions/workflows/security-weekly.yml/badge.svg)](https://github.com/issamdbg/sentinelops/actions/workflows/security-weekly.yml)

**Defensive scope.** SentinelOps only analyses data its own team feeds it (asset inventory, scanner reports, application logs). It does not scan, probe or attack third parties and ships no offensive tooling.

---

## What it does

| Area | Implemented capability |
|---|---|
| **Asset inventory** | CRUD with soft delete, criticality tier, tags, owner, search/filter/pagination; only private/loopback/link-local IPs accepted; per-asset API key (SHA-256 stored, prefix shown once, rotate/revoke). |
| **Vulnerability management** | Manual findings + importers for **Trivy** JSON, **OWASP ZAP** JSON and a generic JSON schema; CVSS v3/v4-derived severity, OWASP Top 10:2025 mapping via CWE lookup + text heuristics, SHA-256 fingerprint dedup (re-import updates `last_seen`), SLA due dates (7/30/90/180 days) and overdue tracking, guarded state machine, CSV export. |
| **Log ingestion & detection** | `POST /api/v1/logs/batch` authenticated with `X-Asset-Key`; four explainable detection rules (**R1** brute force, **R2** impossible travel, **R3** off-hours privilege change, **R4** rate anomaly vs. 7-day baseline); 30-minute alert dedup; live alert feed over WebSocket; CSV export; full log search. |
| **Authentication** | Argon2id password hashing, password policy (length, top-10k common-password list, email reuse, repetition), short-lived HS256 access JWT, single-use rotating refresh tokens (hashed at rest) with **reuse detection that revokes every session**, TOTP MFA + 10 single-use backup codes, session listing, logout / logout-all. |
| **Authorization** | Three roles — `admin`, `analyst`, `viewer` — enforced server-side on every route; viewer is strictly read-only; admin-only user management and audit access. |
| **Audit trail** | Append-only, hash-chained audit log (`entry_hash = SHA-256(prev_hash ‖ canonical_payload)`) covering authentication, assets, findings, imports, log ingestion, alerts and user management; admin-only verify endpoint detects tampering; PostgreSQL advisory lock prevents multi-worker forks; migration documents the `REVOKE UPDATE, DELETE` grant. |
| **Dashboard** | Next.js 16 / React 19 / TypeScript SOC-style UI: KPI cards, findings-over-time, severity donut, top-risk assets, OWASP distribution, live WebSocket alert feed, findings/assets/alerts/audit/settings workspaces, MFA enrolment with QR code, CSV downloads with formula-injection protection. |
| **Rate limiting & hardening** | Redis-backed sliding windows (per-IP, per-account, per-asset key) with in-memory fallback, 5 MB body cap, strict Pydantic schemas (`extra="forbid"`), security headers + API CSP, generic error messages, constant-time credential checks, timing-equalised login for unknown users. |
| **DevSecOps** | GitHub Actions CI on PostgreSQL 18 + Redis 8, migrations up/down/up, demo seed + smoke test, pytest with coverage gate, frontend lint/typecheck/Vitest/build, container builds, Semgrep, pip-audit, npm audit, Trivy, Gitleaks; weekly security workflow; Dependabot; hardened non-root containers. |

---

## Architecture

```mermaid
flowchart LR
    subgraph Browser
        WEB["Next.js 16 dashboard<br/>React 19 · Tailwind · Recharts"]
    end
    subgraph Collectors["Data sources (defensive)"]
        SCAN["Trivy / ZAP / generic<br/>scan output"]
        LOGS["Application log<br/>shipers"]
    end
    subgraph Backend["FastAPI API (uvicorn)"]
        API["/api/v1<br/>JWT auth · RBAC · strict schemas"]
        RULES["Importers · Findings engine<br/>Log rules R1–R4 · Audit chain"]
        WS["WebSocket alert feed"]
    end
    PG[("PostgreSQL 18<br/>SQLite for local dev/tests")]
    RD[("Redis 8<br/>rate limits")]

    WEB -->|HTTPS JSON + Bearer JWT| API
    WEB -.->|WSS alerts| WS
    SCAN -->|admin/analyst import<br/>JSON| API
    LOGS -->|X-Asset-Key| API
    API --> RULES
    RULES --> PG
    API --> RD
    RULES --> WS
```

Trust boundaries and the full STRIDE register live in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

---

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python 3.12+, FastAPI, SQLAlchemy 2 async, Alembic, Pydantic v2, PyJWT, argon2-cffi, pyotp, redis-py, psycopg 3 |
| Database / cache | PostgreSQL 18 (production, Docker Compose, CI) · Redis 8 (rate limiting) · SQLite via aiosqlite (local dev and tests) |
| Frontend | Next.js 16 (App Router, standalone output), React 19, TypeScript strict, Tailwind CSS, Recharts, qrcode.react |
| Testing | pytest + pytest-cov, Vitest; CI smoke test against PostgreSQL 18 + Redis 8 |
| Security tooling | Semgrep (`p/owasp-top-ten`, `p/python`, `p/typescript`, `p/secrets`), pip-audit, npm audit, Trivy, Gitleaks |
| Containers | Multi-stage Dockerfiles, non-root users, read-only root filesystems, `no-new-privileges`, healthchecks |

---

## Repository layout

```
sentinelops/
├── backend/
│   ├── app/
│   │   ├── main.py                 # app factory, middleware, security headers, routes
│   │   ├── config.py               # pydantic-settings, production JWT_SECRET guard
│   │   ├── db.py / models.py       # async engine/session, SQLAlchemy models
│   │   ├── security.py             # Argon2id, JWT, TOTP, backup codes, API keys
│   │   ├── rate_limit.py           # Redis sliding-window limiter + memory fallback
│   │   ├── deps.py / schemas.py    # auth deps, RBAC guards, strict schemas
│   │   ├── ws.py                   # alert broadcaster
│   │   ├── data/common_passwords.txt
│   │   ├── routers/                # auth, users, assets, findings, imports,
│   │   │                           # logs, alerts, audit, stats, ws
│   │   └── services/               # audit_chain, findings, importers, exporters,
│   │                               # log_analysis, mapping_owasp2025
│   ├── alembic/                    # initial migration (upgrade/downgrade)
│   ├── scripts/seed_demo.py        # deterministic demo data
│   ├── tests/                      # 53 tests incl. security regression suite
│   ├── requirements.txt            # pinned runtime deps (audited by pip-audit)
│   ├── Dockerfile
│   ├── alembic.ini
│   ├── pyproject.toml
│   └── README.md
├── frontend/
│   ├── app/                        # /login, /dashboard, /findings, /assets,
│   │                               # /alerts, /audit, /settings
│   ├── components/                 # layout, tables, charts, modals, drawers
│   ├── lib/                        # typed api-client (refresh queue), auth context,
│   │                               # roles, formatters, types
│   ├── tests/                      # Vitest unit tests
│   ├── Dockerfile
│   ├── next.config.ts
│   ├── proxy.ts                    # cookie-based route redirects (non-secret marker)
│   ├── README.md
│   └── package.json
├── docs/                           # overview, implementation notes, threat model
├── .github/workflows/              # ci.yml, security-weekly.yml (+ dependabot.yml)
├── docker-compose.yml              # PostgreSQL 18 + Redis 8 + api + web
├── .env.example
├── Makefile
├── LICENSE
└── README.md
```

---

## Quick start

### Option A — Docker Compose (full stack)

```bash
git clone https://github.com/issamdbg/sentinelops.git
cd sentinelops
cp .env.example .env                # dev defaults work as-is; set a strong JWT_SECRET for production
docker compose up --build -d
docker compose exec api python scripts/seed_demo.py --with-alerts --reset
```

- Dashboard: <http://localhost:3000>
- API docs (Swagger): <http://localhost:8000/docs>
- Health: <http://localhost:8000/health>

The API container runs `alembic upgrade head` before starting uvicorn. Both app ports bind to `127.0.0.1` only; PostgreSQL and Redis are not published on the host.

### Option B — local development (no Docker needed)

**Backend** (Python 3.12+):

```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"

# Use SQLite + the in-process limiter for zero-dependency local dev:
export DATABASE_URL="sqlite+aiosqlite:///./sentinelops.db"
export REDIS_URL="memory://"
# PowerShell equivalent:
#   $env:DATABASE_URL="sqlite+aiosqlite:///./sentinelops.db"; $env:REDIS_URL="memory://"

alembic upgrade head
python scripts/seed_demo.py --with-alerts --reset
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

**Frontend** (Node 22+):

```bash
cd frontend
cp .env.example .env.local          # NEXT_PUBLIC_API_URL=http://localhost:8000
npm ci
npm run dev                         # http://localhost:3000
```

### Demo accounts (seeded data only)

| Role | Email | Password |
|---|---|---|
| admin | `admin@sentinelops.dev` | `Sentinel#Root2026!` |
| analyst | `analyst@sentinelops.dev` | `Sentinel#Triage2026!` |
| viewer | `viewer@sentinelops.dev` | `Sentinel#Guest2026!` |

> These credentials are created only by `scripts/seed_demo.py`. Never seed demo data on a production deployment; create accounts through `POST /api/v1/auth/bootstrap` (first admin, disabled after that) and `POST /api/v1/users`.

The seed creates **50 private assets**, **300 findings** (mixed states/SLA outcomes), **15 alerts**, raw log events and an initial audit chain (`system.seed`).

### Empty database bootstrap

If you are not seeding demo data, create the first administrator once:

```bash
curl -X POST http://localhost:8000/api/v1/auth/bootstrap \
  -H "Content-Type: application/json" \
  -d '{"email":"admin@example.com","full_name":"Admin","password":"<strong passphrase>"}'
```

Subsequent accounts are created by an admin via `POST /api/v1/users`; the bootstrap endpoint returns `403` once any user exists.

---

## Testing & quality gates

```bash
# Backend
cd backend
.venv/Scripts/python -m ruff check app tests scripts
.venv/Scripts/python -m pytest --cov=app --cov-branch --cov-report=term

# Frontend
cd frontend
npm run lint && npm run typecheck && npm test && npm run build
```

Current backend suite: **53 passing, 1 environment-gated skip**, **~81% branch-aware coverage**. Frontend: **25 Vitest unit tests** (refresh queue/token handling, role helpers, formatters) plus lint, typecheck and production build. See [`docs/06-PHASE-TESTING-SAST.md`](docs/06-PHASE-TESTING-SAST.md) for the inventory and security regression tests.

CI (`.github/workflows/ci.yml`) runs on every push/PR:

1. **backend** — ruff, `alembic upgrade → downgrade → upgrade` and demo seed against **PostgreSQL 18**, smoke test with **Redis 8**, pytest coverage gate (≥75%).
2. **frontend** — `npm ci`, ESLint, TypeScript, Vitest, production build.
3. **containers** — builds both Docker images.
4. **sast** — Semgrep (`p/owasp-top-ten`, `p/python`, `p/typescript`, `p/secrets`, blocking on ERROR findings).
5. **sca** — pip-audit (pinned runtime requirements), `npm audit --omit=dev --audit-level=high`, Trivy filesystem scan (vuln/secret/misconfig).
6. **secrets** — Gitleaks full-history scan.

`.github/workflows/security-weekly.yml` repeats the SCA/SAST/secret scans on a weekly schedule.

---

## API overview (`/api/v1`)

| Method & path | Access | Purpose |
|---|---|---|
| `POST /auth/bootstrap` | public (once) | Create the first admin |
| `POST /auth/login` | public (rate-limited) | Password login or `mfa_required` challenge |
| `POST /auth/token` | public (hidden from schema) | OAuth2 password-form compatibility (no MFA accounts) |
| `POST /auth/mfa/verify` | public (MFA token) | Complete MFA login with TOTP or backup code |
| `POST /auth/refresh` / `logout` / `logout-all` | token / user | Rotate refresh token, logout, revoke all sessions |
| `GET /auth/sessions`, `GET /auth/me` | any user | Active sessions, profile |
| `POST /auth/mfa/enroll`, `confirm`, `disable` | any user | TOTP enrolment + backup codes, disable with password |
| `GET/POST /users`, `GET/PATCH /users/{id}` | admin | User management |
| `GET/POST /assets`, `GET/PATCH/DELETE /assets/{id}` | viewer read · analyst/admin write | Asset inventory (soft delete) |
| `GET /assets/options` | any user | Lightweight asset selector |
| `POST/DELETE /assets/{id}/api-key` | analyst/admin | Rotate / revoke ingestion key |
| `GET/POST /findings`, `GET/DELETE /findings/{id}` | viewer read · analyst/admin create · admin delete | Findings |
| `PATCH /findings/{id}/state` | analyst/admin | Guarded state transition |
| `GET /findings/export.csv` | any user | CSV export (formula-safe) |
| `POST /imports/trivy`, `/imports/zap`, `/imports/generic` | analyst/admin | Scanner ingestion + dedup |
| `POST /logs/batch` | `X-Asset-Key` | Log ingestion + rules R1–R4 + alerts |
| `GET /logs` | any user | Log search/pagination |
| `GET /alerts`, `GET /alerts/export.csv` | any user | Alert list / CSV |
| `POST /alerts/{id}/acknowledge` | analyst/admin | Acknowledge (idempotent) |
| `GET /audit`, `GET /audit/verify`, `GET /audit/export.csv` | admin | Audit trail, chain verification, CSV |
| `GET /stats/summary` | any user | Dashboard aggregates |
| `WS /ws/alerts?token=<access>` | any user | Live alert feed |

Interactive OpenAPI documentation is served at `/docs` (ReDoc at `/redoc`). All request bodies use strict schemas that reject unknown fields.

### Log detection rules

| Rule | Name | Trigger | Severity |
|---|---|---|---|
| R1 | Brute force | ≥ 5 failed logins from one source IP within 5 minutes | high |
| R2 | Impossible travel | Same user, two different countries within 1 hour (local/unknown ignored) | critical |
| R3 | Off-hours privilege change | `permission_change` / `role_change` outside 06:00–18:00 UTC or on weekends | medium |
| R4 | Rate anomaly | Events in one hour > 10 × max(asset 7-day hourly baseline, 1) | medium |

Alerts are deduplicated per `(rule, asset, source_key)` within `ALERT_DEDUP_MINUTES` (default 30): repeats increment `count`, refresh `last_seen_at` and reopen acknowledgement. Each generated/updated alert is broadcast to connected WebSocket clients.

### Importing scanner output (defensive)

```bash
# 1. Rotate an ingestion key for an asset (analyst/admin)
curl -X POST http://localhost:8000/api/v1/assets/<asset-id>/api-key \
  -H "Authorization: Bearer <access_token>"

# 2. Ship application logs (key shown once at creation)
curl -X POST http://localhost:8000/api/v1/logs/batch \
  -H "X-Asset-Key: so_..." -H "Content-Type: application/json" \
  -d '{"events":[{"timestamp":"2026-12-23T10:00:00Z","event_type":"login_failed","source_ip":"203.0.113.10","user":"alice","message":"login failed"}]}'

# 3. Import a scan report (analyst/admin)
curl -X POST http://localhost:8000/api/v1/imports/trivy \
  -H "Authorization: Bearer <access_token>" -H "Content-Type: application/json" \
  --data-binary @trivy-report.json
```

Generic importer schema:

```json
{
  "scan_date": "2026-12-01",
  "findings": [
    {
      "title": "SQL Injection in /api/v1/search",
      "asset_hostname": "api-prod-01",
      "cve": "CVE-2026-12345",
      "cvss": 9.1,
      "cwe": ["CWE-89"],
      "path": "/api/v1/search",
      "description": "Boolean-based SQL injection"
    }
  ]
}
```

Unknown asset hostnames are rejected (`422`) — create the asset first. Fingerprints match on `SHA-256(cve | asset | path)` (or normalised title when no CVE exists), so re-uploading a report updates `last_seen` rather than duplicating rows.

---

## Security highlights

- **Passwords**: Argon2id (`time_cost=3`, 64 MiB, parallelism 4, 32-byte hash); min 12 chars; top-10k common-password check (including common base words with digits/symbols appended); email-local-part reuse rejected; unknown-account logins perform a dummy Argon2id verification to reduce timing leakage.
- **Tokens**: HS256 access tokens (15 min default) with `type` claim pinning; MFA challenge tokens (5 min) cannot be used as access tokens; refresh tokens are 48-byte random values stored only as SHA-256; replay of a rotated token returns `401` and revokes all active sessions for that user, writing `auth.refresh_reuse_detected` to the audit chain.
- **MFA**: TOTP (RFC 6238, ±1 step window) with QR provisioning URI, confirmation required before activation, 10 single-use Argon2id-hashed backup codes, disable requires the current password.
- **RBAC**: dependency-enforced (`require_role`) across every router; viewer mutations tested endpoint-by-endpoint; admins cannot deactivate or demote themselves.
- **Audit chain**: canonical JSON payload stored verbatim; verification recomputes hashes and checks payload/column consistency and linkage; API exposes no mutation route for audit events; PostgreSQL advisory transaction lock serialises appends across workers; migration documents role grants (`REVOKE UPDATE, DELETE`).
- **CSV exports**: cells starting with `= + - @` (and tab/CR) are prefixed with `'` to prevent spreadsheet formula injection (`services/exporters.py`, covered by tests).
- **Headers**: `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP/CORP, `Permissions-Policy`, API `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `Cache-Control: no-store` on API responses, HSTS in production. Frontend sends CSP + frame protections for all pages.
- **Input validation**: strict schemas reject unknown fields; CVE format, hostname syntax, CVSS 0–10, CWE normalisation, private-only asset IPs, bounded pagination and body size limits.
- **Production guard**: `Settings` refuses `ENVIRONMENT=production` with a `JWT_SECRET` shorter than 32 characters or containing weak markers (`change-me`, `insecure`, `dev-only`, `secret`).

Details, implementation notes and residual risks: [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) · [`docs/00-OVERVIEW.md`](docs/00-OVERVIEW.md).

---

## Documentation

| Document | Contents |
|---|---|
| [`docs/00-OVERVIEW.md`](docs/00-OVERVIEW.md) | Problem, scope, architecture, data model, design decisions |
| [`docs/01-PHASE-SETUP.md`](docs/01-PHASE-SETUP.md) | Repository layout, tooling, environment variables |
| [`docs/02-PHASE-BACKEND.md`](docs/02-PHASE-BACKEND.md) | FastAPI app, SQLAlchemy models, Alembic migrations, API conventions |
| [`docs/03-PHASE-AUTH-RBAC.md`](docs/03-PHASE-AUTH-RBAC.md) | Password policy, JWT/refresh rotation, MFA, RBAC, audit trail |
| [`docs/04-PHASE-FRONTEND.md`](docs/04-PHASE-FRONTEND.md) | Next.js dashboard, API client refresh queue, pages, UX |
| [`docs/05-PHASE-SECURITY-FEATURES.md`](docs/05-PHASE-SECURITY-FEATURES.md) | Findings engine, importers, OWASP 2025 mapping, log rules, alerting |
| [`docs/06-PHASE-TESTING-SAST.md`](docs/06-PHASE-TESTING-SAST.md) | Test inventory, security regression suite, static analysis gates |
| [`docs/07-PHASE-CICD.md`](docs/07-PHASE-CICD.md) | CI/CD pipelines, supply-chain and secret scanning |
| [`docs/08-PHASE-DOCKER-DEPLOY.md`](docs/08-PHASE-DOCKER-DEPLOY.md) | Container build, Compose stack, production checklist |
| [`docs/09-PHASE-THREAT-MODEL.md`](docs/09-PHASE-THREAT-MODEL.md) | Threat model summary and link to the full register |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | STRIDE register, trust boundaries, OWASP/ASVS mapping, residual risks |
| [`docs/10-PHASE-LAUNCH.md`](docs/10-PHASE-LAUNCH.md) | Demo data, portfolio notes and launch material |
| [`docs/LINKEDIN_POSTS.md`](docs/LINKEDIN_POSTS.md) | Ready-to-post project write-ups |

> The `NN-PHASE-*.md` filenames are retained from the project's original build plan; each file now documents the implemented system for that area rather than a plan.

---

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 ISSAM (issamdbg).
