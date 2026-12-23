# 00 — Project Overview: SentinelOps

## 1. What SentinelOps is

**SentinelOps** is a self-hosted, defensive vulnerability and log analysis platform ("mini SIEM") for small security teams. It lets a team:

1. Register its **own internal assets** (servers, web apps, APIs) and track ownership, criticality and tags.
2. Import **vulnerability scanner output** (Trivy, OWASP ZAP, generic JSON) and manage findings by severity, OWASP Top 10:2025 category, state and SLA.
3. Ship **application logs** with a per-asset API key and receive rule-based anomaly alerts (brute force, impossible travel, off-hours privilege changes, rate anomalies) in real time.
4. Operate everything through a **Role-Based Access Control** dashboard (`admin`, `analyst`, `viewer`) with MFA-capable login and a **tamper-evident audit trail**.

**Defensive security only.** SentinelOps analyses data that the team itself feeds it. It performs no scanning, no probing and no offensive activity against any target.

## 2. Implemented feature set

### F1 — Asset inventory

- CRUD for assets: hostname, IP, OS, criticality (`low` / `medium` / `high` / `critical`), owner, tags.
- **Private-range IP validation only** — explicit allow-list of `10/8`, `172.16/12`, `192.168/16`, `127/8`, `169.254/16`, `fc00::/7`, `fe80::/10`, `::1/128` (`backend/app/schemas.py`).
- Search, criticality filter, tag filter, pagination with `Link` headers, soft delete (`is_deleted`) and `include_deleted` listing.
- Per-asset ingestion API keys: 40-char random body prefixed `so_`, only SHA-256 hash + 10-char display prefix persisted, reveal once on rotate, revoke endpoint (`backend/app/routers/assets.py`).
- Each asset response includes open and critical finding counts.

### F2 — Findings & vulnerability management

- Create findings manually or via importers: title, description, CVE ID (validated `CVE-YYYY-NNNN+`), CWE list (normalised `CWE-<n>`), CVSS score (0–10) and vector, path, scanner, OWASP category override.
- **Severity** derived from CVSS when present (≥9.0 critical, ≥7.0 high, ≥4.0 medium, >0 low, 0 info), otherwise scanner hint, otherwise `medium`.
- **OWASP Top 10:2025** mapping via CWE lookup table and text heuristics; CWE-89 → A05, CWE-22/639 → A01, CWE-1104 → A03, etc. The two 2025 additions (A02 Security Misconfiguration, A03 Software Supply Chain Failures) and A10 Mishandling of Exceptional Conditions are present in `backend/app/services/mapping_owasp2025.py`.
- **Fingerprint deduplication**: `SHA-256(cve | asset | path)` with normalised title fallback when no CVE exists. Re-imports update `last_seen` (and refresh severity/OWASP if missing) instead of inserting duplicates.
- **SLA due dates** assigned at creation: critical 7 days, high 30, medium 90, low 180, info none. Overdue = active state with `sla_due_at` in the past.
- **Guarded state machine** (`services/findings.py`):
  - `open → triaged | in_progress | mitigated | accepted_risk`
  - `triaged → in_progress | mitigated | accepted_risk`
  - `in_progress → triaged | mitigated | accepted_risk`
  - `mitigated → open`
  - `accepted_risk → open | mitigated`
  - `mitigated_at` is set when entering `mitigated` and cleared when reopened.
- Filters: severity, state, OWASP category, asset, search, overdue, sorting (`cvss`, `sla`, `newest`, `oldest`), pagination, CSV export.

### F3 — Importers (defensive, JSON)

- `POST /api/v1/imports/trivy` — Trivy JSON (`Results[].Vulnerabilities[]`), extracts CVE/GHSA IDs, CVSS v3/v4 scores and vectors, CWE IDs, severity hint, target path. `ArtifactName` is matched against asset hostname (prefix before `:`), with an optional `asset_hostname` override in the payload.
- `POST /api/v1/imports/zap` — OWASP ZAP JSON (`site[].alerts[]`), one finding per alert instance URI, risk code → severity hint, CWE ID, hostname derived from `site.@name`.
- `POST /api/v1/imports/generic` — documented generic schema with `scan_date` and `findings[]`.
- Unknown hostnames are rejected with `422` (no implicit asset creation). Payload sanitation strips HTML/control characters from imported text; scan dates are parsed from common ISO/RFC formats.
- Import summaries report `created`, `updated`, `total_processed` and the affected findings.

### F4 — Log ingestion & rule-based detection

- `POST /api/v1/logs/batch` accepts up to `MAX_LOG_BATCH_EVENTS` (default 5000) events authenticated by `X-Asset-Key`; denied attempts are audited (`logs.ingest_denied`) and return `401`.
- Events persist timestamp, level, message, user, source IP, country, event type.
- Rules (pure functions in `backend/app/services/log_analysis.py`):

  | Rule | Detection | Severity | Dedup key |
  |---|---|---|---|
  | R1 | ≥ 5 failed logins from one source IP within 5 minutes (sliding window) | high | `ip:<ip>` |
  | R2 | Same user authenticating successfully from two different countries within 1 hour (LOCAL/UNKNOWN ignored) | critical | `user:<user>` |
  | R3 | Privilege/permission change outside 06:00–18:00 UTC or on a weekend | medium | `user:<user>` |
  | R4 | Events in one hour > 10 × max(7-day hourly baseline, 1); baseline = persisted events for the asset over the previous 7 days ÷ 168 | medium | `asset-rate` |

- **Alert dedup**: alerts match on `(asset_id, rule_id, source_key)` within `ALERT_DEDUP_MINUTES` (30). Repeats increment `count`, refresh `last_seen_at`/details and reopen the alert (reset acknowledgement). Otherwise a new alert row is created.
- **Live feed**: every created/updated alert is broadcast over `WS /api/v1/ws/alerts?token=<access_token>` (`hello`, `alert` messages, `ping` → `pong`).
- Alert list filters: rule, severity, acknowledged, asset, hours window; CSV export; idempotent acknowledge endpoint for analyst/admin.

### F5 — Authentication, authorization, audit

- Argon2id hashing, password policy, rate-limited login, generic errors with dummy-hash timing equalisation.
- HS256 access JWT (15 min), MFA challenge token (5 min), rotating refresh tokens (7 days) hashed at rest with reuse detection revoking all sessions.
- TOTP MFA with QR provisioning URI and 10 single-use backup codes.
- RBAC: `admin` / `analyst` / `viewer` enforced via `require_role` dependencies.
- Hash-chained audit trail with admin-only verify endpoint, CSV export and filters.
- Full detail: [`03-PHASE-AUTH-RBAC.md`](03-PHASE-AUTH-RBAC.md).

### F6 — Dashboard

Next.js 16 App Router UI with login/MFA, live dashboard, findings workspace (filters, detail drawer, transitions, create, imports, CSV), assets workspace (CRUD, API keys), alerts, audit verification and MFA/session settings. Detail: [`04-PHASE-FRONTEND.md`](04-PHASE-FRONTEND.md).

## 3. Architecture

```mermaid
flowchart TB
    subgraph Untrusted["Untrusted zone"]
        BROWSER["Browser (Next.js dashboard)"]
        SRC["Internal log shippers<br/>(X-Asset-Key)"]
    end
    subgraph App["Application network (docker compose)"]
        WEB["web — Next.js standalone<br/>:3000"]
        API["api — FastAPI/uvicorn :8000<br/>JWT · RBAC · rules · audit"]
    end
    subgraph Data["Data network"]
        PG[("PostgreSQL 18<br/>users, assets, findings,<br/>logs, alerts, audit")]
        RD[("Redis 8<br/>sliding-window limits")]
    end
    BROWSER -->|HTTP JSON / Bearer| API
    BROWSER -->|WSS| API
    SRC -->|HTTPS JSON + key| API
    WEB -->|serves UI| BROWSER
    API --> PG
    API --> RD
```

Design decisions:

- **Portable persistence** — SQLAlchemy 2 async models with a `UTCDateTime` decorator that normalises timezone-aware UTC values on both PostgreSQL and SQLite. PostgreSQL is used in Compose and CI; SQLite keeps local development and unit tests zero-dependency.
- **Explicit audit writes** — routers call `write_audit()` inside the same transaction as the business mutation, so state changes and their audit rows commit atomically. There is no implicit middleware magic.
- **Pure domain services** — findings rules, importers, log analytics, exporters and audit chain are pure functions/classes that are unit-tested without HTTP or a database (except the chain DB test).
- **Rate limiter abstraction** — Redis sorted-set sliding windows; when Redis is unreachable or `REDIS_URL=memory://`, an in-process fallback keeps local dev and tests functional (documented residual risk for multi-worker production).
- **Strict schemas** — every request schema inherits `StrictModel` (`extra="forbid"`, whitespace stripping), so unknown fields are rejected with `422`.

## 4. Data model

| Table | Key columns | Notes |
|---|---|---|
| `users` | `id` (UUID str), `email` unique, `full_name`, `password_hash`, `role`, `is_active`, `totp_secret`, `totp_pending_secret`, `totp_enabled`, `backup_code_hashes` (JSON) | Argon2id hashes only |
| `refresh_tokens` | `id`, `user_id`, `token_hash` unique, `ip`, `user_agent`, `created_at`, `expires_at`, `revoked_at`, `replaced_by` | raw token never stored |
| `assets` | `id`, `hostname`, `ip`, `os`, `criticality`, `owner_id`, `tags` (JSON), `api_key_hash`, `api_key_prefix`, `api_key_created_at`, `api_key_last_used_at`, `is_deleted`, timestamps | soft delete |
| `findings` | `id`, `asset_id`, `title`, `description`, `cve_id`, `cwe_ids` (JSON), `cvss_score`, `cvss_vector`, `severity`, `owasp_category`, `state`, `fingerprint` unique, `path`, `scanner`, `first_seen`, `last_seen`, `sla_due_at`, `mitigated_at`, timestamps | dedup via fingerprint |
| `alerts` | `id`, `asset_id`, `rule_id`, `severity`, `title`, `details` (JSON), `source_key`, `count`, `is_acknowledged`, `acknowledged_by/at`, `first_seen_at`, `last_seen_at`, `created_at` | 30-min dedup window |
| `log_events` | `id`, `asset_id`, `timestamp`, `level`, `message`, `user`, `source_ip`, `country`, `event_type`, `created_at` | indexed by asset+timestamp |
| `audit_events` | `id` (int autoinc), `actor_id`, `actor_email`, `action`, `entity_type`, `entity_id`, `diff` (JSON), `ip`, `prev_hash` (32 B), `entry_hash` (32 B), `entry_payload` (text), `created_at` | hash chain, append-only |

Migrations live in `backend/alembic/` (initial revision `20261223_0001`). `alembic upgrade head` / `downgrade base` are exercised in CI on PostgreSQL 18.

## 5. Non-goals and honest limitations

- **Single-tenant** team tool: all authenticated users of a role can see all assets/findings; there is no per-tenant or per-owner data partitioning (owner is informational).
- **No active scanning / no offensive tooling** by design.
- **Country resolution** for R2 uses an offline fixture table plus private/local classification; production deployments that need real geolocation should plug in a local MaxMind GeoLite2 database in `resolve_country`.
- **No email/push notifications** — alerts are surfaced in-app and via WebSocket.
- **No Playwright browser E2E or schemathesis fuzzing** is included; coverage comes from pytest, Vitest and the CI smoke test against PostgreSQL + Redis.
- **Residual security risks** are tracked explicitly in [`THREAT_MODEL.md`](THREAT_MODEL.md).
