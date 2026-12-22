# SentinelOps — Secure Vulnerability & Log Analysis Platform

> **Flagship portfolio project: Cybersecurity × Full-Stack Development.**
> A production-grade, defensive-security platform: a self-hosted web application where security teams register assets, ingest vulnerability scan results and application logs, and triage findings through a RBAC-protected dashboard with a full audit trail.

![Status](https://img.shields.io/badge/status-active-success) ![License](https://img.shields.io/badge/license-MIT-blue) ![Security](https://img.shields.io/badge/OWASP-ASVS_L2-green)

---

## Why this project gets you hired

Most GitHub portfolios show either a CRUD app **or** a security script. Hiring managers for hybrid **Cybersecurity + Full-Stack Developer** roles almost never see both in one repo. SentinelOps demonstrates, in a single deployed product:

| Skill recruiters filter for | Where it lives in this repo |
|---|---|
| Secure authentication (OAuth2, JWT rotation, MFA) | `backend/app/api/auth/` |
| RBAC / Authorization | `backend/app/core/rbac.py` |
| Audit logging & tamper-evidence | `backend/app/services/audit.py` |
| Vulnerability ingestion & analysis (CVSS, OWASP Top 10:2025 mapping) | `backend/app/services/findings.py` |
| Log anomaly detection (defensive, rule-based) | `backend/app/services/log_analysis.py` |
| Modern frontend (Next.js 16, React 19, TypeScript) | `frontend/` |
| DevSecOps: SAST/SCA in CI, container hardening | `.github/workflows/`, `docker/` |
| Threat modeling documentation | `docs/THREAT_MODEL.md` |
| Testing discipline (unit, integration, security regression) | `backend/tests/`, `frontend/tests/` |

**Every security control is traced to an OWASP ASVS 4.0.3 requirement ID in the docs** — that single habit puts this repo above 95% of applicant portfolios.

---

## Tech Stack (versions verified November 2026)

| Layer | Technology | Version |
|---|---|---|
| Frontend | Next.js + React + TypeScript | Next.js **16.4 LTS** (React 19.3) |
| UI | Tailwind CSS + Recharts | latest stable |
| Backend | Python FastAPI | **0.136+** (0.124 minimum) |
| Auth | OAuth2 Password + JWT (access/refresh), TOTP MFA | — |
| Database | PostgreSQL | **18.x** (17.x also fine) |
| Cache / rate-limit | Redis | 8.x |
| Testing | pytest + Vitest + Playwright | latest |
| Security tooling | Semgrep, Trivy, pip-audit, Gitleaks | latest |
| CI/CD | GitHub Actions | — |
| Deploy | Docker Compose → Fly.io / Railway / VPS | — |
| Standards | OWASP Top 10:2025, OWASP ASVS 4.0.3 Level 2 | — |

---

## Repository Layout

```
sentinelops/
├── README.md                  ← this file
├── docs/
│   ├── 00-OVERVIEW.md         ← what & why, architecture, security posture
│   ├── 01-PHASE-SETUP.md      ← Phase 1: repo, tooling, skeleton
│   ├── 02-PHASE-BACKEND.md    ← Phase 2: FastAPI core, DB models
│   ├── 03-PHASE-AUTH-RBAC.md  ← Phase 3: auth, JWT rotation, RBAC, audit
│   ├── 04-PHASE-FRONTEND.md   ← Phase 4: Next.js dashboard
│   ├── 05-PHASE-SECURITY-FEATURES.md ← Phase 5: vuln ingestion, log analysis
│   ├── 06-PHASE-TESTING-SAST.md      ← Phase 6: tests + security scanning
│   ├── 07-PHASE-CICD.md       ← Phase 7: GitHub Actions pipelines
│   ├── 08-PHASE-DOCKER-DEPLOY.md     ← Phase 8: containers + deployment
│   ├── 09-PHASE-THREAT-MODEL.md      ← Phase 9: STRIDE threat model
│   └── 10-PHASE-LAUNCH.md     ← Phase 10: polish, portfolio, LinkedIn
├── backend/
│   ├── app/
│   │   ├── api/               ← routers: auth, assets, findings, logs, audit
│   │   ├── core/              ← config, security, rbac, rate_limit
│   │   ├── models/            ← SQLAlchemy models
│   │   ├── schemas/           ← Pydantic schemas
│   │   └── services/          ← findings, log_analysis, audit, exporters
│   ├── tests/
│   ├── alembic/               ← DB migrations
│   ├── pyproject.toml
│   └── Dockerfile
├── frontend/
│   ├── app/                   ← App Router pages
│   ├── components/
│   ├── lib/                   ← api client, auth context
│   ├── tests/
│   └── Dockerfile
├── docker/docker-compose.yml
├── .github/workflows/         ← ci.yml, security.yml, deploy.yml
└── docs/LINKEDIN_POSTS.md     ← 10 ready-to-post LinkedIn updates
```

---

## Quick Start (after Phase 1–3)

```bash
git clone https://github.com/<your-username>/sentinelops.git
cd sentinelops
docker compose -f docker/docker-compose.yml up --build
# Frontend: http://localhost:3000  ·  API docs: http://localhost:8000/docs
```

## 10-Phase Roadmap (each phase = one .md plan your AI agent executes)

| Phase | File | Outcome |
|---|---|---|
| 1 | [00-PHASE-SETUP](docs/01-PHASE-SETUP.md) | Repo scaffold, toolchains, commit hooks |
| 2 | [02-PHASE-BACKEND](docs/02-PHASE-BACKEND.md) | FastAPI + PostgreSQL + migrations + CRUD |
| 3 | [03-PHASE-AUTH-RBAC](docs/03-PHASE-AUTH-RBAC.md) | JWT rotation, MFA, RBAC, audit log |
| 4 | [04-PHASE-FRONTEND](docs/04-PHASE-FRONTEND.md) | Next.js dashboard, charts, forms |
| 5 | [05-PHASE-SECURITY-FEATURES](docs/05-PHASE-SECURITY-FEATURES.md) | Vuln ingestion, CVSS scoring, log anomaly rules |
| 6 | [06-PHASE-TESTING-SAST](docs/06-PHASE-TESTING-SAST.md) | pytest/Vitest/Playwright + Semgrep/Trivy/pip-audit |
| 7 | [07-PHASE-CICD](docs/07-PHASE-CICD.md) | CI with security gates, coverage badge |
| 8 | [08-PHASE-DOCKER-DEPLOY](docs/08-PHASE-DOCKER-DEPLOY.md) | Hardened images, live HTTPS deployment |
| 9 | [09-PHASE-THREAT-MODEL](docs/09-PHASE-THREAT-MODEL.md) | STRIDE model + mitigations doc |
| 10 | [10-PHASE-LAUNCH](docs/10-PHASE-LAUNCH.md) | Demo data, README polish, LinkedIn launch |

## License

MIT — see [LICENSE](LICENSE).
