# Implementation Notes 06 — Testing & Security Scanning

> Describes the tests and scans that exist in the repository. Run backend commands from `backend/` and frontend commands from `frontend/`.

## 1. Test stack

| Layer | Tool | Location | What it covers |
|---|---|---|---|
| Backend unit + integration | pytest, pytest-asyncio, FastAPI `TestClient`, pytest-cov | `backend/tests/` | Pure domain services, HTTP flows, RBAC, auth/MFA, refresh reuse, log rules, importers, audit chain, security headers |
| Frontend unit | Vitest + jsdom | `frontend/tests/` | API client refresh single-flight queue and token handling, role helpers, formatters |
| CI database smoke | pytest-free Python script via `TestClient` against running PostgreSQL 18 + Redis 8 | `.github/workflows/ci.yml` `backend` job | Migrations up/down/up, deterministic seed, admin login, stats totals, audit verify |
| Static analysis | Semgrep, ruff | CI + local | Python/TypeScript/OWASP/secrets rules; ruff lint |
| Dependency / supply chain | pip-audit, npm audit, Trivy, Gitleaks | CI + weekly workflow | Pinned Python runtime deps, production npm deps, filesystem vulns/secrets/misconfig, git-history secrets |

Not present: Playwright browser E2E, React component tests, Schemathesis fuzzing, Bandit, or a penetration test. See §7.

## 2. Backend suite inventory

`pytest` collects **54 tests: 53 passing, 1 skipped** (the environment-gated live PostgreSQL audit-grant test). With `--cov=app --cov-branch`: **81%** combined coverage (2436 statements, 393 missed). CI fails below **75%**.

| File | Collected | Focus |
|---|---|---|
| `tests/conftest.py` | — | `make_settings`, `app`, `client` fixtures (SQLite in-memory, `memory://` limiter, relaxed test limits), `bootstrap_admin`, `create_team`, `create_asset` helpers |
| `tests/test_services.py` | 18 | CVSS severity bands, severity resolution order, SLA due dates, fingerprint determinism/normalisation, state transitions + overdue logic, OWASP 2025 mapping (10 categories + CWE lookup), generic/Trivy/ZAP parsers and error paths, rules R1–R4 positive and negative cases, CSV formula neutralisation, password policy + Argon2id, JWT access vs. MFA token type pinning, refresh-token/backup-code/TOTP/API-key helpers, audit chain round-trip + tamper detection |
| `tests/test_api_auth.py` | 10 | `/health` + security headers, bootstrap-once + admin user creation, login validation + `/me`, expired access token, refresh rotation/reuse, logout/logout-all, MFA enrol/TOTP/backup codes/disable, RBAC matrix, login rate limit (`429` + `Retry-After`), strict schemas rejecting unknown fields |
| `tests/test_api_core.py` | 6 | Assets CRUD/filters/soft delete/API-key rotate+revoke, findings lifecycle/filters/export/transitions/duplicate `409`, importers dedup/SLA/unknown-host `422`, log ingestion exercising R1–R4 + 30-minute alert dedup + acknowledge + audit entries, stats summary + audit export, WebSocket hello/ping/invalid-token close |
| `tests/test_no_public_ip_accepted.py` | 14 | Parametrised public/documentation/malformed IPs rejected on create; private ranges accepted; PATCH also rejects public IPs |
| `tests/test_refresh_reuse_revokes_family.py` | 1 | Replaying a rotated refresh token revokes the successor **and** an unrelated active session, returns `401`, and writes `auth.refresh_reuse_detected` |
| `tests/test_audit_chain_detects_tamper.py` | 1 | Mutating a stored audit row in the database is detected by `/api/v1/audit/verify` with `first_broken_id` and a payload reason |
| `tests/test_viewer_cannot_mutate.py` | 1 | Parametrised over every mutating endpoint with a viewer token → `403` |
| `tests/test_login_no_user_enumeration.py` | 1 | Unknown email and wrong password return identical `401` body; median timing ratio stays below 3× (with a 5 ms floor) |
| `tests/test_audit_table_immutable.py` | 2 | OpenAPI exposes no `PATCH`/`PUT`/`DELETE` under `/api/v1/audit`; migration contains the documented `REVOKE UPDATE, DELETE` / `GRANT SELECT, INSERT` statements. `test_audit_update_denied_for_app_role` is skipped unless `SENTINELOPS_TEST_DB_ROLE=1` (requires PostgreSQL with a restricted app role) |

Test environment notes:

- Tests always run against **SQLite in-memory** and `memory://` rate limiter via `tests/conftest.py`, regardless of CI environment variables; this keeps them hermetic and fast (~20 s). PostgreSQL 18 + Redis 8 are covered by the CI migration, seed and smoke-test steps instead.
- Emails use `@example.com` because `email-validator` rejects special-use `.test` TLDs.
- Test passwords: `Sentinel#Root2026!` (admin), `Sentinel#Triage2026!` (analyst), `Sentinel#Guest2026!` (viewer).

## 3. Frontend tests

Vitest configuration: `frontend/vitest.config.mts` (node environment, alias `@/`, `tests/**/*.test.ts`). **25 tests in three suites**, all passing:

- `tests/api-client.test.ts` — access token kept in memory while the refresh token persists in `localStorage`; single-flight refresh queue (`refreshPromise`) with concurrent 401s sharing one `POST /auth/refresh`; retry-once semantics; auth-event emission and token clearing on refresh failure; URL building and error descriptions.
- `tests/roles.test.ts` — role normalisation and UI capability helpers match the backend RBAC matrix (viewer has no mutating capabilities; analyst can manage assets/findings/alerts/imports but not delete findings, users or audit; admin has everything).
- `tests/format.test.ts` — UTC date/time formatting, relative times, SLA countdowns, numbers/CVSS/percentages, OWASP labels, alert rule names/descriptions, transition map, list parsing, text helpers.

These are pure unit tests; there is no React Testing Library component suite or Playwright E2E in the repository. Verification of UI behaviour relies on `npm run lint`, `npm run typecheck`, `npm test`, `npm run build` and the manual walkthrough in [`10-PHASE-LAUNCH.md`](10-PHASE-LAUNCH.md).

## 4. SAST / SCA / secret scanning

| Tool | Scope | Command / workflow step | Gate |
|---|---|---|---|
| **ruff** | `backend/app`, `backend/tests`, `backend/scripts` | `ruff check app tests scripts` (CI `backend`) | Any error fails |
| **Semgrep** `1.190.0` | `backend/app`, `backend/scripts`, `frontend/app`, `frontend/components`, `frontend/lib` with `p/owasp-top-ten`, `p/python`, `p/typescript`, `p/secrets` | `.github/workflows/ci.yml` `sast` job; excludes tests, `.venv`, `node_modules`, `.next`, `alembic/versions` | Blocks on `--severity ERROR` (`--error`) |
| **pip-audit** | `backend/requirements.txt` (pinned runtime deps) | `pip-audit --requirement backend/requirements.txt --strict` (CI `sca`, weekly) | Any known vuln fails |
| **npm audit** | production npm deps | `npm audit --omit=dev --audit-level=high` (CI `sca`, weekly) | High/critical fails |
| **Trivy** | filesystem: vulns, secrets, misconfig | `aquasecurity/trivy-action@v0.36.0`, `CRITICAL,HIGH`, `ignore-unfixed: true` (CI `sca`, weekly) | Any fixable high/critical fails; `.trivyignore` empty |
| **Gitleaks** `v8.30.1` | full git history | `detect --source /repo --config /repo/.gitleaks.toml --redact --exit-code 1` (CI `secrets`, weekly) | Any finding fails; allow-list limited to docs, tests, `.env.example`, lockfile |
| **Dependabot** | pip, npm, Docker, Actions | `.github/dependabot.yml` | Weekly PRs, grouped |
| **Container builds** | both Dockerfiles | CI `containers` job | Build failure blocks |

## 5. Local verification status

Verified on the development machine for this snapshot:

- `ruff check app tests scripts` → clean.
- `pytest --cov=app --cov-branch` → 53 passed, 1 skipped, 81% coverage.
- Alembic `upgrade head → downgrade base → upgrade head` on SQLite; demo seed (`--with-alerts --reset`) produces 3 users / 50 assets / 300 findings / 15 alerts.
- pip-audit against `backend/requirements.txt` → no known vulnerabilities; `npm audit --omit=dev` → 0 vulnerabilities.
- Gitleaks (`v8.30.1`) against the staged SentinelOps file tree → no leaks (after adding the inline `gitleaks:allow` on the CI-only test `JWT_SECRET` and aligning the allow-list patterns).
- Frontend `npm run lint` → clean; `npm run typecheck` → clean; `npm test` → 3 files, 25 tests passed; `npm run build` (with `NEXT_PUBLIC_API_URL=http://localhost:8000`) → production build with 9 static routes + proxy.
- Semgrep over both backend and frontend sources (`p/owasp-top-ten`, `p/python`, `p/typescript`, `p/secrets`, `--severity ERROR`) → 0 blocking findings.

Not verified locally (and therefore delegated to GitHub Actions):

- `docker compose up` and both `docker build` commands — the development host has only the Docker CLI, no daemon.
- PostgreSQL 18 + Redis 8 runtime checks (migration up/down/up, seed, login/stats/audit smoke test) — run in the CI `backend` job.
- Live PostgreSQL audit-grant denial (`SENTINELOPS_TEST_DB_ROLE=1`) — run manually against a provisioned non-owner role; skipped otherwise.

## 6. Security regression suite

The explicit security tests are:

1. `test_no_public_ip_accepted.py` — private-IP-only asset policy.
2. `test_refresh_reuse_revokes_family.py` — refresh-token replay revokes the session family.
3. `test_audit_chain_detects_tamper.py` — audit tampering is detected with a precise location.
4. `test_viewer_cannot_mutate.py` — every mutating endpoint denies viewers.
5. `test_login_no_user_enumeration.py` — identical responses and bounded timing difference for unknown accounts.
6. `test_audit_table_immutable.py` — no API mutation route for audit; migration documents DB-role immutability (live PG check env-gated).

Supporting tests: `test_api_auth.py::test_rbac_matrix` (analyst vs. admin boundaries), `test_services.py::test_password_policy_and_hashing` / `test_jwt_access_and_mfa_tokens` (token type confusion, weak passwords), `test_api_core.py::test_findings_lifecycle_filters_export_and_transitions` (CSV formula neutralisation end-to-end).

## 7. Known gaps / honest notes

- The coverage gate is 75% and current branch-aware coverage is 81%; the untested remainder is mostly error branches in routers (visible in the coverage report) — `stats.py`, parts of `logs.py`/`findings.py`/`imports.py`.
- No browser E2E, accessibility automation or Lighthouse check is committed.
- Semgrep blocks only `ERROR`-severity findings; `WARNING`/`INFO` findings require manual review.
- pip-audit does not audit dev-only Python extras; npm audit excludes dev dependencies.
- Trivy skips unfixed vulnerabilities and is only run in CI (no local Docker daemon on the authoring machine at snapshot time).
- Live PostgreSQL app-role immutability requires an operator-provisioned role; see `docs/THREAT_MODEL.md` §5.
