# Project Write-ups (Portfolio / LinkedIn)

> Honest, ready-to-adapt posts describing the **implemented** SentinelOps project. Replace nothing with fictional claims: there is no hosted demo URL or third-party audit. Attach your own screenshots from a local `docker compose up` run. Link to the repository: <https://github.com/issamdbg/sentinelops>.

---

## 1 — Project overview (best as the main launch post)

Built and open-sourced **SentinelOps** — a self-hosted vulnerability & log analysis platform for small security teams. It's a defensive tool: you feed it your own scanner reports and application logs, it helps you triage findings against SLAs and spot suspicious patterns, all behind MFA-capable auth and a tamper-evident audit log.

What's inside:
• FastAPI + SQLAlchemy 2 + Alembic, PostgreSQL 18 in production, Redis 8 for rate limiting
• Next.js 16 / React 19 / TypeScript dashboard with Recharts and a live WebSocket alert feed
• Trivy, OWASP ZAP and generic JSON importers with fingerprint deduplication and OWASP Top 10:2025 mapping
• Four explainable log rules (brute force, impossible travel, off-hours privilege change, rate anomaly) with 30-minute alert dedup
• Argon2id, JWT access + rotating refresh tokens with reuse detection, TOTP MFA, RBAC (admin/analyst/viewer), hash-chained audit log with a verify endpoint
• CI on PostgreSQL 18 + Redis 8: migrations up/down/up, demo seed + smoke test, pytest coverage gate, ESLint/TypeScript/Vitest/build, Docker builds, Semgrep, pip-audit, npm audit, Trivy, Gitleaks

Repo + docs (including the STRIDE threat model): https://github.com/issamdbg/sentinelops

#cybersecurity #appsec #devsecops #fastapi #nextjs #owasp

---

## 2 — Auth & audit trail

The part of SentinelOps I enjoyed designing most: authentication you can attack in tests, not just trust.

• Passwords hashed with Argon2id; policy rejects common passwords (including base words with digits/symbols appended) and email-local-part reuse
• Unknown-account logins still perform a dummy Argon2id verification so timing doesn't reveal whether the email exists (there's a test asserting the timing ratio stays bounded)
• 15-minute HS256 access tokens with type-claim pinning; 5-minute MFA challenge tokens can't be used as access tokens
• Refresh tokens are stored only as SHA-256 hashes and rotate on every use. Replaying a rotated token returns 401 **and revokes every active session for that user**, with an `auth.refresh_reuse_detected` audit entry
• TOTP MFA with QR enrolment and 10 single-use backup codes
• Audit events are hash-chained (`SHA-256(prev_hash || canonical_payload)`), verified by an admin-only endpoint, serialised across API workers with a PostgreSQL advisory transaction lock

Tests cover reuse revocation, tamper detection, login non-enumeration, RBAC negative cases and the audit-immutability checks. Details: `docs/03-PHASE-AUTH-RBAC.md`.

#appsec #authentication #owasp #securityengineering

---

## 3 — Findings engine & importers

SentinelOps ingests scan output defensively:

• Trivy JSON, OWASP ZAP JSON and a documented generic JSON schema
• Findings deduplicated by SHA-256 fingerprint (`cve | asset | path`, or normalised title when there's no CVE) — re-imports update `last_seen` instead of duplicating rows
• OWASP Top 10:2025 mapping via CWE lookup plus text heuristics, including the newer A02 Security Misconfiguration, A03 Software Supply Chain Failures and A10 Mishandling of Exceptional Conditions categories
• SLA due dates (critical 7d, high 30d, medium 90d, low 180d), overdue tracking and a guarded state machine for triage transitions
• CSV exports neutralise spreadsheet formula injection (`=`, `+`, `-`, `@` prefixed with `'`)

Unknown asset hostnames are rejected rather than auto-created, and the importers type-check untrusted JSON rather than trusting the scanner output.

#vulnerabilitymanagement #owasp #python

---

## 4 — Rule-based log detection

For small teams, explainable detections beat mysterious ML. SentinelOps ships four pure-function rules:

• R1 brute force: ≥ 5 failed logins from one IP in 5 minutes
• R2 impossible travel: same user, two different countries within 1 hour (LOCAL/UNKNOWN ignored; offline fixture table, no third-party calls)
• R3 off-hours privilege change: permission/role change outside 06:00–18:00 UTC or on a weekend
• R4 rate anomaly: an hour's events exceed 10× the asset's 7-day hourly baseline

Alerts deduplicate per `(rule, asset, source_key)` within a 30-minute window — repeats increment the count and reopen acknowledgement. New/updated alerts are pushed over a WebSocket feed. Log batches authenticate with a per-asset API key stored only as a SHA-256 hash, and denied ingest attempts are audited.

#siem #blueteam #loganalysis #detectionengineering

---

## 5 — DevSecOps pipeline

Security gates only matter if they can fail a build. SentinelOps' GitHub Actions pipeline has six jobs on every push/PR:

• **backend** — PostgreSQL 18 + Redis 8 services: ruff, Alembic upgrade → downgrade → upgrade, deterministic demo seed, real login/stats/audit-verify smoke test, pytest with branch coverage gate
• **frontend** — npm ci, ESLint, TypeScript, Vitest, production Next.js build
• **containers** — builds both multi-stage Docker images
• **sast** — Semgrep (`p/owasp-top-ten`, `p/python`, `p/typescript`, `p/secrets`) blocking on ERROR findings
• **sca** — pip-audit on pinned runtime requirements, `npm audit --omit=dev --audit-level=high`, Trivy filesystem scan for vulns/secrets/misconfig
• **secrets** — Gitleaks full-history scan with a narrow allow-list

There's also a weekly scheduled scan workflow, grouped Dependabot updates, and a PR template with a security checklist. Honest note: I didn't stage a fake secret to "prove" the gate on camera — the workflow files and configs are in the repo for anyone to inspect.

#devsecops #sast #cicd #supplychainsecurity

---

## 6 — Full-stack dashboard

The UI is Next.js 16 App Router + React 19 + TypeScript (strict) + Tailwind:

• LOGIN → optional TOTP/backup-code challenge → protected workspace
• Dashboard with KPI cards, findings-over-time, severity donut, OWASP distribution, top-risk assets and a reconnecting WebSocket alert feed
• Findings, assets, alerts, audit and settings workspaces with filters, pagination, detail drawers, modals and CSV downloads
• A typed API client with a **single-flight refresh queue** — concurrent requests that hit an expired access token wait for one refresh call instead of racing and tripping reuse detection
• Role-aware UI (viewer is read-only) backed by server-side RBAC, plus security headers and a Content-Security-Policy in `next.config.ts`

Small detail I liked: the `so_session` cookie is just a non-secret routing marker so logged-out visitors don't see a flash of protected UI — it is never treated as authorization; the API validates the JWT on every request.

#nextjs #react #typescript #fullstack

---

## 7 — Threat model & honest limitations

The repo includes `docs/THREAT_MODEL.md`: trust boundaries, a 12-item STRIDE register scored Impact × Likelihood, each mitigation tied to a file and a test, an OWASP Top 10:2025 matrix, and a residual-risk section.

Writing down what the system does **not** protect against was as useful as listing the controls: the refresh token lives in `localStorage` on a same-origin app (the access token is memory-only); the WebSocket passes the access token as a query parameter; the default Compose stack connects to PostgreSQL as the owner role, so the documented `REVOKE UPDATE, DELETE ON audit_events` grant must be applied by the operator; the Redis limiter degrades to per-process memory if Redis is down; R2 uses an offline country table rather than GeoIP; and there's no hosted demo or third-party pen-test.

Repo: https://github.com/issamdbg/sentinelops

#threatmodeling #stride #applicationsecurity #securityengineering

---

## Posting tips

- Attach 1–2 screenshots from your own local Compose run (dashboard, audit verify, CI summary) — don't imply a hosted instance exists.
- Add the repo link in the first comment if you prefer; the posts above keep it inline for clarity.
- Keep claims tied to files in the repo: if you change the code, update the docs and these posts together.
