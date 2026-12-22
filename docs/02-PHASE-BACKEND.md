# Phase 2 — Backend Core: FastAPI + PostgreSQL + Migrations

**Goal:** Database schema, ORM models, Alembic migrations, and authenticated-less CRUD for assets & findings behind a versioned API.

## Data Model (SQLAlchemy 2.x, PostgreSQL 18)

```
users        (id uuid pk, email uq, password_hash, totp_secret, role enum: admin|analyst|viewer,
              is_active, created_at)
assets       (id uuid pk, hostname, ip inet, os, criticality enum, owner_id fk users, tags text[],
              is_deleted bool, created_at, updated_at)
findings     (id uuid pk, asset_id fk, title, cve_id, cvss_score numeric, cvss_vector,
              owasp_category enum(A01..A10 per Top 10:2025), severity enum(info|low|medium|high|critical),
              state enum(open|triaged|in_progress|mitigated|accepted_risk), fingerprint uq,
              first_seen, last_seen, sla_due_at, created_at)
alerts       (id uuid pk, asset_id fk, rule_id enum(R1..R4), severity, details jsonb,
              is_acknowledged, created_at)
audit_events (id bigserial pk, actor_id fk, action text, entity_type, entity_id, diff jsonb,
              ip inet, prev_hash bytea, entry_hash bytea, created_at)   -- hash-chained
refresh_tokens (id uuid pk, user_id fk, token_hash, expires_at, revoked_at, replaced_by)
```

## API Endpoints (all under `/api/v1`)

| Method | Path | Purpose |
|---|---|---|
| GET/POST | `/assets`, `/assets/{id}` (GET/PATCH/DELETE) | Asset CRUD (DELETE = soft) |
| GET/POST | `/findings`, `/findings/{id}` | Findings list (filter: severity, state, asset, owasp) / create |
| PATCH | `/findings/{id}/state` | State transition with validation |
| GET | `/findings/export` | CSV export (streaming) |
| GET | `/stats/summary` | KPI counts for dashboard |
| GET | `/health` | Liveness |

## Tasks

1. SQLAlchemy 2.x models + `alembic init`; write initial migration; **downgrade/upgrade round-trip test**.
2. Pydantic v2 schemas: `AssetCreate/Update/Read`, `FindingCreate/Read`, strict types (`IPvAnyAddress` for private ranges only — write a validator rejecting public IPs).
3. Repository layer (SQLAlchemy async sessions, parameterized queries only).
4. Router implementations with **proper status codes** (201 on create, 204 on delete).
5. Pagination: `?page=&page_size=` with `Link` headers.
6. `GET /stats/summary`: counts by severity, open findings, MTTR (avg `mitigated - first_seen`).
7. Seed script `scripts/seed_demo.py` (50 assets, 300 findings, deterministic Faker).

## Security Note (build it right the first time)

- **Zero string-formatted SQL.** Every query through SQLAlchemy constructs.
- Pydantic strict mode; reject unknown fields (`model_config = ConfigDict(extra="forbid")`).
- Return no ORM objects directly — always response schemas (prevents data leakage).

## Acceptance Criteria

- [ ] `alembic upgrade head && alembic downgrade base && alembic upgrade head` succeeds cleanly.
- [ ] CRUD round-trip via `/docs` (Swagger) works for assets and findings.
- [ ] POST `/assets` with a public IP (e.g. `8.8.8.8`) → `422`.
- [ ] `GET /findings?severity=critical&page=1` returns filtered, paginated results.
- [ ] `GET /findings/export` streams a valid CSV.
- [ ] `pytest tests/test_assets.py tests/test_findings.py` green (use `testcontainers` or a local Postgres).

## Test Commands

```bash
cd backend && alembic upgrade head
cd backend && python scripts/seed_demo.py
cd backend && pytest tests/ -q --cov=app --cov-report=term-missing
```
