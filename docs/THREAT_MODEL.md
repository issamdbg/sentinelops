# SentinelOps Threat Model

**Scope:** the self-hosted SentinelOps stack in this repository — Next.js 16 dashboard, FastAPI API, PostgreSQL 18, Redis 8, the Docker Compose deployment and the GitHub Actions pipeline.
**Method:** STRIDE per element/trust boundary; priority is a lightweight DREAD-style **Impact × Likelihood** (each 1–5) score. This is a design-review artefact, not a penetration-test report or a certification.
**Status legend:** ✅ implemented and covered by code/tests · 🟡 implemented with a documented limitation · 🔧 operational step (must be applied by the operator; not enforceable by app code alone).

---

## 1. System model

### 1.1 Components and trust boundaries

```mermaid
flowchart TB
    subgraph TB1["TB1 — Untrusted client zone"]
        BROWSER["Browser<br/>Next.js dashboard"]
        SHIPPER["Log shippers / collectors<br/>X-Asset-Key"]
        SCANNER["Scanner reports<br/>Trivy / ZAP / JSON"]
    end
    subgraph TB2["TB2 — Public app edge (TLS reverse proxy in prod)"]
        WEB["web — Next.js standalone :3000<br/>CSP · security headers"]
        API["api — FastAPI/uvicorn :8000<br/>JWT · RBAC · strict schemas · rate limits"]
    end
    subgraph TB3["TB3 — Internal data network (not published on host)"]
        PG[("PostgreSQL 18<br/>users · assets · findings<br/>logs · alerts · audit_events")]
        RD[("Redis 8<br/>sliding-window rate limits")]
        WS["In-process WebSocket broadcaster"]
    end
    subgraph TB4["TB4 — Supply chain / CI"]
        GH["GitHub Actions<br/>Semgrep · pip-audit · npm audit · Trivy · Gitleaks"]
        REG["Pinned dependencies<br/>requirements.txt · package-lock.json"]
    end

    BROWSER -->|HTTPS JSON + Bearer access JWT| API
    BROWSER -.->|WSS ?token=access JWT| WS
    BROWSER -->|HTTP :3000| WEB
    SHIPPER -->|HTTPS JSON + X-Asset-Key| API
    SCANNER -->|operator upload, Bearer JWT| API
    WEB --> BROWSER
    API --> PG
    API --> RD
    API --> WS
    GH --> REG
    REG --> API
    REG --> WEB
```

### 1.2 Assets to protect

| Asset | Why it matters |
|---|---|
| User credentials, TOTP secrets, backup codes | Account takeover → access to all asset/finding/log data and admin actions |
| Refresh tokens / sessions | Long-lived session theft |
| Per-asset ingestion API keys | Log forgery or alert flooding for one asset |
| Asset inventory, findings, logs, alerts | Sensitive internal topology and vulnerability exposure data |
| Audit trail (`audit_events`) | Non-repudiation, forensic reconstruction |
| PostgreSQL and Redis | Direct access bypasses all application controls |
| CI/CD pipeline and dependencies | Supply-chain compromise reaches production |

### 1.3 Actors

- **Legitimate users** — `admin`, `analyst`, `viewer`, authenticated with password (+ optional TOTP).
- **Log shippers / scanner operators** — authenticated with a per-asset key or analyst/admin JWT.
- **Anonymous internet client** — can reach `/auth/login`, `/auth/bootstrap` (only before first user), `/auth/refresh`, `/health`, docs.
- **Malicious or compromised insider** — authenticated user with a low-privilege role or a stolen session.
- **Compromised dependency / CI contributor** — supply-chain attacker.

---

## 2. STRIDE threat register

| ID | Element / boundary | STRIDE | Threat | I×L | Mitigation (code) | Evidence (tests / workflow) | Status |
|---|---|---|---|---|---|---|---|
| **T01** | Auth API, TB1→TB2 | Spoofing | Credential stuffing / password guessing on `/auth/login` | 4×4 = 16 | Argon2id hashing (`backend/app/security.py`), password policy rejecting top-10k/common base words and email-local reuse (`security.validate_password`, `backend/app/schemas.py`), per-IP 5/min + per-account 15/h sliding windows (`backend/app/routers/auth.py`, `backend/app/rate_limit.py`), generic errors + dummy-hash timing equalisation, optional TOTP MFA | `test_login_no_user_enumeration.py::test_login_no_user_enumeration`, `test_api_auth.py::test_login_rate_limit_returns_429_with_retry_after`, `test_services.py::test_password_policy_and_hashing`, `test_api_auth.py::test_mfa_enrollment_totp_backup_codes_and_disable` | ✅ |
| **T02** | Auth tokens, TB1→TB2 | Spoofing | JWT forgery via weak/misused signing secret or algorithm confusion | 5×2 = 10 | HS256 pinned in `decode_token` (`security.py`), `type` claim checked for every token (`access` vs `mfa`), `jti`/`exp`/`iat`/`sub` required; `Settings` refuses `ENVIRONMENT=production` with `<32`-char or weak-marker `JWT_SECRET` (`backend/app/config.py`); Compose requires `${JWT_SECRET:?...}`; `.env.example` is documentation-only; Gitleaks scans history | `test_services.py::test_jwt_access_and_mfa_tokens`, `test_api_auth.py::test_expired_access_token_rejected`, `test_api_auth.py::test_bootstrap_once_and_user_admin`; CI `secrets` job (`.github/workflows/ci.yml`) | ✅ |
| **T03** | Sessions, TB1→TB2 | Spoofing | Stolen refresh token replayed after rotation | 4×3 = 12 | Refresh tokens are 48 random bytes, stored only as SHA-256 (`backend/app/routers/auth.py`); single-use rotation (`replaced_by`); replay of a revoked token revokes **all** active refresh tokens for the user and writes `auth.refresh_reuse_detected`; refresh rate-limited 60/min/IP; logout and logout-all endpoints; deactivated users rejected on every request (`backend/app/deps.py`) | `test_refresh_reuse_revokes_family.py::test_refresh_reuse_revokes_family`, `test_api_auth.py::test_refresh_rotation_and_reuse_detection`, `test_api_auth.py::test_logout_and_logout_all`; frontend single-flight refresh queue in `frontend/lib/api-client.ts` (`frontend/tests/api-client.test.ts`) | ✅ |
| **T04** | API authorization, TB1→TB2 | Elevation of privilege / Tampering | Viewer or analyst performs privileged mutation; access to another role's functions (IDOR/BFLA) | 4×3 = 12 | `require_role(...)` dependency on every router (`backend/app/routers/*.py`, `backend/app/deps.py`) checks the role from the **database**, not the JWT claim; viewer read-only; admin-only users/audit/delete-finding; admin self-demote/deactivate guard; UUID identifiers; strict schemas reject unknown fields | `test_viewer_cannot_mutate.py::test_viewer_cannot_mutate`, `test_api_auth.py::test_rbac_matrix`, `test_api_auth.py::test_strict_schemas_reject_unknown_fields`, `test_api_auth.py::test_bootstrap_once_and_user_admin` | ✅ |
| **T05** | Audit trail, TB2→TB3 | Repudiation / Tampering | Admin or DB user alters/deletes audit rows to hide actions | 5×2 = 10 | Append-only hash chain `entry_hash = SHA-256(prev_hash ‖ canonical_json(payload))` with payload stored verbatim (`backend/app/services/audit_chain.py`); no PATCH/PUT/DELETE routes under `/api/v1/audit`; `GET /audit/verify` recomputes chain, payload and hash consistency; PostgreSQL transaction-scoped advisory lock serialises appends across workers; migration documents `REVOKE UPDATE, DELETE` / `GRANT SELECT, INSERT` for a non-owner app role (`backend/alembic/versions/20261223_0001_initial_schema.py`) | `test_audit_chain_detects_tamper.py::test_audit_chain_detects_tamper`, `test_services.py::test_audit_chain_roundtrip_and_tamper_detection`, `test_audit_table_immutable.py::test_audit_table_immutable`; env-gated live-role test `test_audit_update_denied_for_app_role` (`SENTINELOPS_TEST_DB_ROLE=1`) | ✅ / 🔧 DB grant |
| **T06** | API responses | Information disclosure | Stack traces, SQL errors, internal paths or secrets leak in responses | 3×4 = 12 | Catch-all exception handler logs server-side, returns generic `{"detail":"internal server error"}` (`backend/app/main.py`); FastAPI `HTTPException` messages are generic; explicit response models prevent hash/secret fields leaking (`backend/app/schemas.py`, `backend/app/routers/common.py`); `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, COOP/CORP, Permissions-Policy; `Cache-Control: no-store` + API CSP on `/api/v1/*`; HSTS when `ENVIRONMENT=production`; `poweredByHeader: false` and security headers in `frontend/next.config.ts` | `test_api_auth.py::test_health_and_security_headers`; `test_api_auth.py::test_login_validation_and_me` (unknown-email and wrong-password responses identical) | ✅ |
| **T07** | Import & log APIs, TB1→TB2 | Denial of service | Oversized or deeply malformed import/log payload exhausts memory or CPU | 3×4 = 12 | `MAX_BODY_BYTES` (5 MB) middleware check on `Content-Length` (`backend/app/main.py`); `MAX_LOG_BATCH_EVENTS` (5000) schema cap (`backend/app/schemas.py`); strict Pydantic models; defensive typed parsing in `backend/app/services/importers.py` with `ImportParseError` → `422`; `MAX_LOG_BATCH_EVENTS` and body cap configurable; global rate limit; JSON body is bounded by the ASGI server / proxy in production | `test_services.py::test_parse_generic_and_errors`, `test_services.py::test_parse_trivy`, `test_services.py::test_parse_zap`, `test_api_core.py::test_importers_dedup_sla_and_errors`, `test_api_auth.py::test_strict_schemas_reject_unknown_fields` | 🟡 see §5 (chunked bodies rely on the edge proxy) |
| **T08** | Log ingestion, TB1→TB2 | Denial of service / Tampering | Stolen asset API key floods fake logs or triggers alert spam | 3×3 = 9 | `X-Asset-Key` validated as SHA-256 hash against asset (`backend/app/routers/logs.py`); per-asset-key sliding window `ASSET_KEY_RATE_LIMIT_PER_MIN=500`; keys shown once, rotatable/revocable in UI/API (`backend/app/routers/assets.py`); alerts deduplicated per `(rule, asset, source_key)` for 30 minutes (`ALERT_DEDUP_MINUTES`), repeats increment `count`; R4 rate anomaly detects volume spikes; all denied/ingest actions audited | `test_api_core.py::test_assets_crud_filters_soft_delete_and_api_keys`, `test_api_core.py::test_log_ingestion_all_rules_dedup_ack_and_audit`, `test_services.py::test_r1_bruteforce_positive_and_negative` … `test_r4_rate_anomaly_and_analyze_batch` | ✅ |
| **T09** | Persistence layer, TB2→TB3 | Tampering / Elevation | SQL injection via filters, search, sorting or import values | 5×2 = 10 | SQLAlchemy 2 async ORM/Core with bound parameters throughout (`backend/app/routers/`, `backend/app/services/`); no raw string-interpolated SQL (the only raw SQL is a static `SELECT pg_advisory_xact_lock(:key)` with a bound parameter in `audit_chain.py`); sort options whitelisted; Pydantic validation of identifiers; Semgrep `p/python` + `p/owasp-top-ten` gate in CI | CI `sast` job (`.github/workflows/ci.yml`); `test_api_core.py::test_findings_lifecycle_filters_export_and_transitions` exercises filter/search queries | ✅ |
| **T10** | Supply chain, TB4 | Tampering | Malicious or vulnerable dependency, Docker base image or GitHub Action | 4×3 = 12 | Runtime Python deps pinned in `backend/requirements.txt` (audited), frontend lockfile `frontend/package-lock.json` committed (`npm ci`), minimal `python:3.12-slim` + `node:22-alpine` multi-stage images, non-root users, grouped Dependabot (`/.github/dependabot.yml`), CI jobs: pip-audit `--strict`, `npm audit --omit=dev --audit-level=high`, Trivy fs, Gitleaks; weekly re-scan (`.github/workflows/security-weekly.yml`) | CI `sca`, `sast`, `secrets`, `containers` jobs; `security-weekly.yml`; `npm ci` in `frontend` job | ✅ |
| **T11** | Web dashboard, TB1 | Tampering | Stored XSS via finding titles, log messages, asset tags or CSV cells; spreadsheet formula injection in exports | 4×3 = 12 | React 19 auto-escaping with no `dangerouslySetInnerHTML` in `frontend/`; importer text sanitised (HTML/control characters stripped, `backend/app/services/importers.py`); CSP `default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, `base-uri 'self'` (denies `eval` in production) plus `X-Frame-Options`, `nosniff`, `Referrer-Policy` (`frontend/next.config.ts`, `frontend/proxy.ts`); access token kept in memory only, refresh token in `localStorage` with 7-day rotation and reuse detection (`frontend/lib/api-client.ts`); CSV exports neutralise cells starting with `= + - @`, tab or CR (`backend/app/services/exporters.py`) | `test_services.py::test_csv_export_neutralises_formulas`, `test_api_core.py::test_findings_lifecycle_filters_export_and_transitions`, `test_services.py::test_parse_generic_and_errors` (HTML stripping); `frontend/tests/format.test.ts`, `frontend/tests/api-client.test.ts` | ✅ / 🟡 CSP allows inline scripts/styles for Next.js (§5) |
| **T12** | Deployment & demo, TB2/TB3 | Spoofing / DoS / Info disclosure | Public demo abuse, exposed DB/Redis ports, secrets in images, over-broad CORS | 2×4 = 8 | Compose publishes only `127.0.0.1:8000` and `127.0.0.1:3000`; PostgreSQL/Redis not port-mapped; API/Redis containers hardened (`no-new-privileges`, API/web `read_only` + `tmpfs /tmp`); API/web run as non-root (backend uid 1000, frontend uid/gid 1001); CORS restricted to `CORS_ORIGINS`; `JWT_SECRET` mandatory interpolation in `docker-compose.yml`; `.dockerignore` excludes `.env`, `.venv`, DB files; production mode enforces strong secret and adds HSTS; demo accounts are seeded only by explicit `seed_demo.py` and include a read-only viewer role | `docker-compose.yml`, `backend/Dockerfile`, `frontend/Dockerfile`, `backend/.dockerignore`, `frontend/.dockerignore`, `.github/workflows/ci.yml` `containers` job | 🔧 operator must deploy behind TLS and not run demo seed in production |

---

## 3. OWASP Top 10:2025 mitigation matrix

Category labels match `backend/app/services/mapping_owasp2025.py` (including the 2025 categories A02, A03 and A10).

| Category | SentinelOps control | Primary evidence |
|---|---|---|
| **A01:2025 — Broken Access Control** | `require_role` on every route, role read from DB, viewer read-only tests, admin self-protection, private-only asset IP allow-list, soft delete filters, no client-trusted role claims | `backend/app/deps.py`, `backend/tests/test_viewer_cannot_mutate.py`, `backend/tests/test_api_auth.py::test_rbac_matrix`, `backend/tests/test_no_public_ip_accepted.py` |
| **A02:2025 — Security Misconfiguration** | Security headers + API CSP, HSTS in production, strict CORS, `read_only`/non-root/no-new-privileges containers, no published DB/Redis ports, `poweredByHeader: false`, production JWT secret guard, `.env.example` contains no real secrets | `backend/app/main.py`, `backend/app/config.py`, `frontend/next.config.ts`, `docker-compose.yml`, `.env.example` |
| **A03:2025 — Software Supply Chain Failures** | Pinned `requirements.txt` + `package-lock.json`, `npm ci`, pinned Docker bases with multi-stage builds, Dependabot, pip-audit, npm audit, Trivy, Gitleaks, Semgrep in CI and weekly | `backend/requirements.txt`, `frontend/package-lock.json`, `.github/workflows/ci.yml`, `.github/workflows/security-weekly.yml`, `.github/dependabot.yml` |
| **A04:2025 — Cryptographic Failures** | Argon2id (time 3, 64 MiB, p=4) for passwords/backup codes; SHA-256 at rest for high-entropy refresh tokens and asset API keys; HS256 with production secret validation; production HSTS; TLS terminated at operator edge proxy | `backend/app/security.py`, `backend/app/config.py`, `backend/tests/test_services.py::test_password_policy_and_hashing`, `::test_refresh_tokens_backup_codes_totp_and_api_keys` |
| **A05:2025 — Injection** | SQLAlchemy bound parameters only, strict Pydantic schemas (`extra="forbid"`), importer text sanitisation, CSV formula neutralisation, React escaping, Semgrep gate | `backend/app/schemas.py`, `backend/app/services/importers.py`, `backend/app/services/exporters.py`, `backend/tests/test_services.py::test_csv_export_neutralises_formulas`, CI `sast` job |
| **A06:2025 — Insecure Design** | Explicit threat model (this file), guarded finding state machine, single-use refresh rotation with reuse detection, fail-closed conversations (strict schemas, unique fingerprints, explicit audit writes in the same transaction) | `backend/app/services/findings.py`, `backend/app/routers/auth.py`, `backend/app/services/audit_chain.py`, `backend/tests/test_refresh_reuse_revokes_family.py`, `backend/tests/test_audit_chain_detects_tamper.py` |
| **A07:2025 — Authentication Failures** | Argon2id, password policy, login rate limits per IP and account, generic login errors with dummy-hash timing, short-lived access JWT, TOTP MFA + single-use backup codes, session listing/logout-all, inactive-user checks on every request | `backend/app/routers/auth.py`, `backend/app/security.py`, `backend/tests/test_login_no_user_enumeration.py`, `backend/tests/test_api_auth.py::test_mfa_enrollment_totp_backup_codes_and_disable`, `backend/tests/test_api_auth.py::test_login_rate_limit_returns_429_with_retry_after` |
| **A08:2025 — Software or Data Integrity Failures** | Hash-chained audit log with verify endpoint, canonical JSON payload, advisory lock for concurrent appends, deduplicated findings keyed by fingerprint, trusted local-only offline country table in R2 (no third-party API) | `backend/app/services/audit_chain.py`, `backend/app/services/findings.py`, `backend/app/services/log_analysis.py`, `backend/tests/test_audit_table_immutable.py` |
| **A09:2025 — Security Logging & Alerting Failures** | Structured audit actions for auth/user/asset/finding/import/ingest/alert events, denied ingest logging, admin audit filters/verify/export, in-app alerting with dedup and WebSocket feed, CI secret/SAST/SCA gates | `backend/app/routers/common.py::write_audit`, `backend/app/routers/audit.py`, `backend/app/routers/logs.py`, `backend/tests/test_api_core.py::test_log_ingestion_all_rules_dedup_ack_and_audit` |
| **A10:2025 — Mishandling of Exceptional Conditions** | Global exception handler returns generic `500` without internals; importers raise typed `ImportParseError` → `422`; importer ignores malformed ZAP `cweid` (`-1`/`0`/empty); rate limiter degrades to bounded in-memory store on Redis errors; DB session rolls back on exception; React error boundaries / API error handling in UI | `backend/app/main.py`, `backend/app/services/importers.py`, `backend/app/rate_limit.py`, `backend/app/db.py`, `backend/tests/test_services.py::test_parse_zap`, `frontend/lib/api-client.ts` |

---

## 4. Control-to-test traceability (quick index)

| Security property | Test / check |
|---|---|
| Audit chain tamper detection | `backend/tests/test_audit_chain_detects_tamper.py`, `backend/tests/test_services.py::test_audit_chain_roundtrip_and_tamper_detection` |
| Audit API has no mutating route | `backend/tests/test_audit_table_immutable.py::test_audit_table_immutable` |
| Audit DB grants (live PostgreSQL) | `backend/tests/test_audit_table_immutable.py::test_audit_update_denied_for_app_role` with `SENTINELOPS_TEST_DB_ROLE=1` |
| Refresh reuse revokes all sessions | `backend/tests/test_refresh_reuse_revokes_family.py` |
| Login does not enumerate users | `backend/tests/test_login_no_user_enumeration.py` |
| Login rate limiting (`429` + `Retry-After`) | `backend/tests/test_api_auth.py::test_login_rate_limit_returns_429_with_retry_after` |
| Viewer cannot mutate anything | `backend/tests/test_viewer_cannot_mutate.py` |
| Role matrix (admin/analyst/viewer) | `backend/tests/test_api_auth.py::test_rbac_matrix` |
| Public IPs rejected on create/update | `backend/tests/test_no_public_ip_accepted.py` |
| CSV formula neutralisation | `backend/tests/test_services.py::test_csv_export_neutralises_formulas`, `backend/tests/test_api_core.py::test_findings_lifecycle_filters_export_and_transitions` |
| Detection rules R1–R4 (positive & negative) | `backend/tests/test_services.py` (`test_r1_…`–`test_r4_…`) |
| Alert dedup + audit on ingest | `backend/tests/test_api_core.py::test_log_ingestion_all_rules_dedup_ack_and_audit` |
| Import parsing + dedup + error handling | `backend/tests/test_services.py::test_parse_*`, `backend/tests/test_api_core.py::test_importers_dedup_sla_and_errors` |
| Strict schemas / unknown fields | `backend/tests/test_api_auth.py::test_strict_schemas_reject_unknown_fields` |
| Security headers | `backend/tests/test_api_auth.py::test_health_and_security_headers` |
| WebSocket auth and protocol | `backend/tests/test_api_core.py::test_alert_websocket_hello_ping_and_invalid_token` |
| Frontend refresh queue, roles, CSV/date formatting | `frontend/tests/api-client.test.ts`, `frontend/tests/roles.test.ts`, `frontend/tests/format.test.ts` |
| Migrations up/down/up + seed on PostgreSQL 18 | `.github/workflows/ci.yml` `backend` job |
| SAST / SCA / secrets / container builds | `.github/workflows/ci.yml` `sast`, `sca`, `secrets`, `containers` jobs |

---

## 5. Residual risks, assumptions and out-of-scope

These are deliberate trade-offs or gaps, listed so reviewers can judge them honestly.

1. **Refresh token in `localStorage` (XSS exposure).** The short-lived access token is memory-only, but the refresh token is stored in `localStorage` so a reload can restore the session. A successful same-origin XSS could read it; Reuse detection limits blast radius but does not prevent theft. Recommended hardening: httpOnly `Secure` `SameSite=Strict` refresh cookie with CSRF protection, or nonce-based CSP with dynamic rendering. Current CSP is restrictive (`default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`, no `unsafe-eval` in production) but allows `'unsafe-inline'` for Next.js hydration scripts and Tailwind/injected styles.
2. **WebSocket token in query string.** `WS /api/v1/ws/alerts?token=<access JWT>` puts a 15-minute access token in the URL, which may appear in reverse-proxy/access logs or browser history. Recommended hardening: short-lived single-use WebSocket ticket or `Sec-WebSocket-Protocol` header auth.
3. **Refresh token is not bound to a device fingerprint.** Session records store IP and user agent for display only; rotation/reuse detection is the control.
4. **Body size cap checks `Content-Length`.** Requests using chunked transfer encoding without `Content-Length` are not rejected by the middleware itself; deploy behind a proxy (nginx/Caddy/Traefik) with its own `client_max_body_size`/body limit, and keep `MAX_LOG_BATCH_EVENTS` low enough for the host.
5. **Audit chain is unkeyed SHA-256.** It detects partial tampering and accidental corruption, and the API exposes no mutation route. An attacker with full database owner privileges could recompute the entire chain (including genesis) and produce a self-consistent forgery unless the chain head is anchored outside the DB (e.g. periodic signed export / WORM storage). The documented `REVOKE UPDATE, DELETE ON audit_events` grant limits the *application* role but is an operational step; the default Compose stack connects as owner.
6. **Single-tenant by design.** All authenticated users can read all assets, findings, logs and alerts according to role; there is no per-asset or per-team partitioning. `owner_id` on assets is informational. Deployments needing multi-tenancy should add tenant scoping before exposing data to multiple customers.
7. **Rate limiter fallback.** When Redis is unavailable the limiter falls back to a per-process memory window for 30 seconds at a time; with `--workers 2` the effective limit can be up to 2× and resets on restart. Redis is mandatory for strict global limits; Redis itself is unauthenticated inside the private Compose network and must not be published.
8. **Per-process WebSocket broadcaster.** Alert broadcasts are in-process. With two uvicorn workers an alert created on worker A is only pushed to WebSocket clients connected to worker A; the alert list/API still shows all alerts. A Redis pub/sub or single worker setup would make the live feed fully consistent.
9. **Login IP behind a proxy.** `deps.client_ip` uses `request.client.host`; the container runs uvicorn with `--proxy-headers`. Set `--forwarded-allow-ips` to the trusted reverse proxy. With plain Docker port mapping the API sees the Docker gateway IP for all browser clients, so per-IP throttles collapse to one bucket while per-account throttles still apply.
10. **No password reset / email verification flow.** Account recovery is an admin action (`POST /api/v1/users` / deactivation) plus MFA disable with password. Adding a reset flow needs an email provider and signed single-use tokens.
11. **TOTP secrets at rest.** TOTP secrets must be readable to verify codes and are stored in `users.totp_secret`; encrypting them with a KMS-held key is future hardening. Backup codes are Argon2id-hashed.
12. **Incident/operational gaps.** No hosted demo, no automated deployment workflow, no backup/restore automation, no centralized log shipping for the API itself, no penetration test or third-party audit. No Playwright browser E2E suite; frontend coverage is Vitest units plus build/typecheck gates.
13. **CI scope limits.** Semgrep blocks only `--severity ERROR` (lower severity findings are informational); `pip-audit` audits `backend/requirements.txt` (runtime) not dev extras; `npm audit --omit=dev` excludes dev dependencies; Trivy `ignore-unfixed: true` skips vulnerabilities with no fix available. Review `security-weekly.yml` results rather than assuming zero risk.
14. **R2 country resolution is offline.** `resolve_country` uses a small fixture table for documentation ranges and maps private/reserved IPs to `LOCAL`/`UNKNOWN`. Real global impossible-travel detection requires plugging in a local GeoIP database (e.g. MaxMind GeoLite2) in `backend/app/services/log_analysis.py`; no third-party API is called, which avoids leaking IPs.
15. **Dependency and base-image currency.** Pins are current as of the repository snapshot; Dependabot and the weekly workflow are the mechanism to stay current. Docker image builds are validated in CI (there is no local Docker daemon requirement for contributors).

---

## 6. Review and change log

| Date | Change |
|---|---|
| 2026-12-23 | Initial threat model written against the implemented codebase (12 STRIDE threats, OWASP Top 10:2025 matrix, residual risks). |

This document should be updated whenever a trust boundary, authentication flow, exposed port or data path changes. No external reviewer has signed off on this model yet; treat it as a living engineering document.
