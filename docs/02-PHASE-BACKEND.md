# Implementation Notes 02 — Backend Core (FastAPI + SQLAlchemy + Alembic)

> Describes the implemented backend. Run commands from `backend/`.

## 1. Application factory

`app/main.py` exposes `create_app(settings: Settings | None = None) -> FastAPI` and the module-level `app = create_app()` used by uvicorn. Each app owns its own `Database`, `RateLimiter`, `asyncio.Lock` (audit serialisation) and `AlertBroadcaster`, attached to `app.state` — tests can build isolated apps with custom settings.

Lifespan behaviour:

- On startup: `database.create_all()` only when `AUTO_CREATE_TABLES=true` (dev/tests). Compose and CI set it to `false` and apply Alembic migrations instead.
- On shutdown: closes the Redis client and disposes the SQLAlchemy engine.

Middleware and handlers:

- CORS limited to `CORS_ORIGINS`; allowed headers `Authorization`, `Content-Type`, `X-Asset-Key`; exposed headers `Link`, `Retry-After`, `Content-Disposition`.
- HTTP middleware rejects bodies larger than `MAX_BODY_BYTES` (`413`), adds security headers on every response (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, `COOP`, `CORP`), adds `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` and `Cache-Control: no-store` to `/api/v1/*` responses, and `Strict-Transport-Security` when `ENVIRONMENT=production`.
- A catch-all exception handler logs the stack trace server-side and returns a generic `{"detail": "internal server error"}` (`500`) without leaking internals.
- `/health`, `/api/v1/health`, `/`, `/docs`, `/redoc`, `/openapi.json`.

Routers included under `API_PREFIX` (`/api/v1`): `auth`, `users`, `assets`, `findings`, `imports`, `logs`, `alerts`, `audit`, `stats`, and the WebSocket router `ws` (`/api/v1/ws/alerts`).

## 2. Persistence layer

`app/db.py`:

- `Database(url)` creates an async engine (`create_async_engine`) and an `async_sessionmaker(expire_on_commit=False)`.
- `get_session` dependency yields a session inside an `async with` block, so closing the session rolls back any uncommitted work on exceptions; `Database.create_all()` creates tables when `AUTO_CREATE_TABLES=true`.
- SQLite engines enable `PRAGMA foreign_keys=ON` on connect; both SQLite (`aiosqlite`) and PostgreSQL (`psycopg`) drivers are installed.

`app/models.py` defines declarative models using SQLAlchemy 2 typed mappings:

- `UTCDateTime` `TypeDecorator` wraps `DateTime(timezone=True)` and normalises values to UTC-aware datetimes on bind and result, because SQLite drops timezone information. This is what lets the same tests run on SQLite while production uses `timestamptz`.
- Enumerations stored as strings: `Role` (`admin`, `analyst`, `viewer`), `Criticality`, `Severity`, `OwaspCategory` (A01–A10), `FindingState` (`open`, `triaged`, `in_progress`, `mitigated`, `accepted_risk`).
- Tables and indexes: `users` (unique `email`), `refresh_tokens` (unique `token_hash`, indexed `user_id`), `assets` (indexed `hostname`, `api_key_hash`, `is_deleted`), `findings` (unique `fingerprint`; indexes on `asset_id`, `cve_id`, `severity`, `state` and composite `asset_id+state`, `severity+state`), `alerts` (indexes incl. composite `rule_id+asset_id+source_key`), `log_events` (indexes incl. composite `asset_id+timestamp`), `audit_events` (auto-increment integer id, index on `entry_hash`, `action`, `entity_type`, `entity_id`).
- JSON columns hold `tags`, `cwe_ids`, `details`, `diff`, `backup_code_hashes` — portable across PostgreSQL (JSON) and SQLite.

## 3. Migrations

- `alembic.ini` + `alembic/env.py` reuse `Settings.database_url` (so the same env var drives the app, migrations and seeds) and run migrations through the async engine using `connection.run_sync(...)`.
- Initial revision `alembic/versions/20261223_0001_initial_schema.py` creates/drops all seven tables and their indexes. Verified `upgrade head → downgrade base → upgrade head` on SQLite locally and PostgreSQL 18 in CI.
- The migration docstring documents the production PostgreSQL hardening grant for the application role:

```sql
REVOKE UPDATE, DELETE ON audit_events FROM sentinel_app;
GRANT SELECT, INSERT ON audit_events TO sentinel_app;
GRANT USAGE, SELECT ON SEQUENCE audit_events_id_seq TO sentinel_app;
```

This is an operational step (the app connects as the owner in the default Compose file); the static guarantees are tested in `tests/test_audit_table_immutable.py`.

## 4. API conventions

- **Versioning**: all business routes under `/api/v1`; OpenAPI at `/openapi.json`, Swagger at `/docs`, ReDoc at `/redoc`.
- **Pagination**: list endpoints return `Page[T]` (`items`, `total`, `page`, `page_size`, `pages`), accept `page`/`page_size` (`page_size` capped at 100) and set an RFC 8288 `Link` header with `first`, `prev`, `next`, `last` relations where applicable (`routers/common.py:set_link_header`).
- **Errors**: FastAPI `HTTPException` with a consistent `{"detail": ...}` body; validation failures return `422` with Pydantic details; the global exception handler hides internal errors.
- **Strict schemas**: `schemas.py` request models inherit `StrictModel` (`extra="forbid"`, whitespace stripping). Validators cover email syntax (`EmailStr`), hostname pattern, private IP ranges, CVE IDs, CWE normalisation, CVSS bounds (0–10), password policy, log batch size, and URL-safe limits on query parameters.
- **Response models**: all responses use explicit Pydantic models (`response_model=...`), so secrets such as password hashes, TOTP secrets, API key hashes and raw keys never leak (raw API key is only returned by the rotate endpoint).
- **Rate limiting**: `global_rate_limit` dependency calls the limiter (`rl:global:<ip>`, `RATE_LIMIT_PER_MIN`/60 s) on every REST router; login, refresh and log ingestion apply additional sliding windows (see 03 and 05).
- **Audit helper**: `routers/common.py:write_audit()` wraps `services/audit_chain.append_audit()` with the app's audit lock, actor and client IP, and is called inside the same transaction as the mutation before `commit()`.

## 5. Route map

| Router | Prefix | Routes |
|---|---|---|
| `auth` | `/auth` | `bootstrap`, `login`, `token` (form, hidden), `mfa/verify`, `refresh`, `logout`, `logout-all`, `sessions`, `me`, `mfa/enroll`, `mfa/confirm`, `mfa/disable` |
| `users` | `/users` | list (search + pagination), create, get, update (admin only) |
| `assets` | `/assets` | list (search/criticality/tag/include_deleted), `options`, create, get, update, soft delete, rotate API key, revoke API key |
| `findings` | `/findings` | list (filters/sort/pagination), create (dedup `409`), `export.csv` + `export` alias, get, patch state, delete (admin) |
| `imports` | `/imports` | `trivy`, `zap`, `generic` (analyst/admin) |
| `logs` | `/logs` | `batch` ingestion (`X-Asset-Key`), list/search (paginated) |
| `alerts` | `/alerts` | list (filters), `export.csv` + `export` alias, `{id}/acknowledge` |
| `audit` | `/audit` | list (filters), `verify`, `export.csv` + `export` alias (admin only) |
| `stats` | `/stats` | `summary` dashboard aggregates |
| `ws` | `/ws` | `/alerts` WebSocket with `?token=<access JWT>` |

Export routes are declared before path-parameter routes so `/findings/export.csv` and `/audit/verify` are never captured as IDs.

## 6. Verified behaviour

- Backend test suite: 53 passed, 1 skipped; ~81% branch-aware coverage.
- PostgreSQL 18 + Redis 8 in CI: migrations up/down/up, deterministic demo seed (3 users, 50 assets, 300 findings, 15 alerts, logs, audit chain), login + stats + audit verify smoke test.
- Ruff clean (`app`, `tests`, `scripts`).
