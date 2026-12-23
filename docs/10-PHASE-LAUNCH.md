# Implementation Notes 10 — Demo, Portfolio & Launch Material

> Kept under the original `10-PHASE-LAUNCH.md` filename for link stability. This page describes what is in the repository and how to demo it; it does not claim a hosted public instance.

## 1. Repository presentation

- **Repository**: <https://github.com/issamdbg/sentinelops> — description is set on GitHub; suggested topics for the repository settings: `cybersecurity`, `fullstack`, `fastapi`, `nextjs`, `devsecops`, `owasp`, `siem`, `threat-modeling`.
- **README**: feature table, Mermaid architecture diagram, quick start (Docker Compose and local dev), demo accounts, API overview, security highlights, documentation index and CI/security workflow badges.
- **Threat model**: [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) with trust boundaries, STRIDE register, OWASP Top 10:2025 matrix, ASVS-style control mapping and residual risks.
- **CI badges**: `ci.yml` (backend on PostgreSQL 18 + Redis 8, frontend, container builds, Semgrep, SCA, Gitleaks) and `security-weekly.yml`.
- **Profile README**: the `issamdbg/issamdbg` profile lists SentinelOps as a flagship project alongside the PHP security labs and the Qt process manager.

## 2. Running the demo locally

```bash
git clone https://github.com/issamdbg/sentinelops.git
cd sentinelops
cp .env.example .env
docker compose up --build -d
docker compose exec api python scripts/seed_demo.py --with-alerts --reset
```

Open <http://localhost:3000> and sign in with one of the seeded accounts:

| Role | Email | Password | What it demonstrates |
|---|---|---|---|
| admin | `admin@sentinelops.dev` | `Sentinel#Root2026!` | Full access: user management, audit log verification, delete findings, MFA enrolment |
| analyst | `analyst@sentinelops.dev` | `Sentinel#Triage2026!` | Triage workflow: state transitions, scanner imports, asset/key management, alert acknowledgement |
| viewer | `viewer@sentinelops.dev` | `Sentinel#Guest2026!` | Read-only dashboard, filters and CSV exports (mutations return `403`) |

The deterministic seed (`backend/scripts/seed_demo.py --with-alerts --reset`) creates **3 users, 50 private assets, 300 findings** (mixed states, severities and SLA due dates spread over recent weeks), **15 alerts**, raw log events including examples that trigger rules R1–R4, and an initial `system.seed` audit event. Running it twice produces the same dataset.

No hosted demo URL is advertised for this project: the intended way to evaluate it is a local Compose run or reading the code/CI. If you deploy it yourself, do **not** run the demo seed in production — create the first admin with `POST /api/v1/auth/bootstrap` and add users through the admin UI/API.

## 3. Suggested 10-minute walkthrough

1. **Login → dashboard** (2 min): KPI cards, 14-day findings trend, severity donut, OWASP distribution, top-risk assets, live alert feed.
2. **Findings** (2 min): filter by severity/state, open a finding drawer, walk a state transition, export CSV (note formula neutralisation).
3. **Assets & log ingestion** (2 min): rotate an asset API key, `POST /api/v1/logs/batch` with `X-Asset-Key` (sample in README), watch a deduplicated alert appear live over WebSocket.
4. **Scanner import** (1 min): `POST /api/v1/imports/trivy` (or generic) with an example report; re-import to show fingerprint dedup and `last_seen` update.
5. **Auth & audit** (2 min): show MFA enrolment in Settings, then as admin open Audit and run “Verify chain”; explain `auth.refresh_reuse_detected` and tamper detection.
6. **CI** (1 min): open the Actions tab — backend job on PostgreSQL 18 + Redis 8, frontend job, container builds, Semgrep/SCA/Gitleaks.

## 4. Launch / portfolio material

- Ready-to-adapt posts: [`LINKEDIN_POSTS.md`](LINKEDIN_POSTS.md) — written against the implemented feature set (no fictional deployment, no invented break-in demo).
- Screenshots to capture locally for a post: dashboard, findings workspace with filters, audit verification banner, CI run summary.
- CV/interview framing: “self-hosted defensive vulnerability & log analysis platform — FastAPI, Next.js 16, PostgreSQL 18, Redis 8; Argon2id + JWT refresh rotation with reuse detection, TOTP MFA, RBAC, hash-chained audit log; DevSecOps CI with Semgrep, pip-audit, npm audit, Trivy, Gitleaks”. See [`THREAT_MODEL.md`](THREAT_MODEL.md) for the security narrative.

## 5. Known gaps / honest notes

- There is no hosted public demo, deployment pipeline, or Playwright browser E2E suite in this repository.
- Screenshots/GIFs are not committed to the repository; capture them from your own local run.
- All seed credentials are intentionally public-looking and restricted to local development; never reuse them on a production deployment.
