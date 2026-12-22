# 00 — Project Overview: SentinelOps

## 1. The Pitch (put this at the top of your GitHub profile too)

> **SentinelOps** is a self-hosted vulnerability and log analysis platform — a "mini SIEM-lite" for small teams. Users register assets (servers, web apps, APIs), upload vulnerability scanner output (Nessus/Trivy/OWASP ZAP JSON), and stream application logs. The platform deduplicates and scores findings (CVSS 4.0 + OWASP Top 10:2025 mapping), runs rule-based anomaly detection on logs, and presents everything on a real-time RBAC-protected dashboard with a tamper-evident audit trail.

**Defensive security only.** This project analyzes data that the team itself feeds it — it performs no attacks, no scanning of third parties, no offensive tooling. That is exactly what you want a hiring manager to see.

## 2. Core Feature Set (what an agent will build)

### F1 — Asset Inventory
- CRUD for assets: hostname, IP (private ranges only, validated), OS, owner, criticality tier (low/medium/high/critical).
- Asset tags and search/filter.
- Soft-delete with audit record.

### F2 — Vulnerability Findings Engine
- Upload findings as JSON (importers for Trivy, OWASP ZAP baseline, and a generic CVSS format).
- Deduplication via fingerprint hash (cve + asset + path).
- CVSS 4.0 base score display + OWASP Top 10:2025 category mapping (A01 Broken Access Control, A02 Security Misconfiguration, A03 Software Supply Chain Failures, A04 Cryptographic Failures, …).
- Findings workflow states: `open → triaged → in_progress → mitigated → accepted_risk`, with state-change audit records.
- SLA breach tracking (critical = 7d, high = 30d, per common industry policy).

### F3 — Log Ingestion & Anomaly Detection (rule-based, defensive)
- `POST /api/v1/logs/batch` accepts structured JSON logs; API-key authenticated per-asset.
- Detection rules (all local Python, no ML needed):
  - R1: Brute-force — ≥5 failed logins from one source in 5 minutes.
  - R2: Impossible travel — same user, two countries within 1 hour.
  - R3: Privilege escalation — permission-change events outside change window.
  - R4: Rate anomaly — request rate > 10× asset 7-day baseline.
- Alerts surface on dashboard + can be exported as CSV.

### F4 — Dashboard & Visualization (Next.js)
- KPI cards: open findings by severity, MTTR (mean time to remediate), alert count 24h, SLA breaches.
- Charts: findings over time (line), severity distribution (donut), top vulnerable assets (bar), alert timeline.
- Findings table with server-side pagination, filtering, CSV export.
- Live alert feed (WebSocket).

### F5 — Security Platform Features (the differentiators)
| Control | Implementation | ASVS 4.0.3 mapping |
|---|---|---|
| Authentication | Argon2id password hashing, OAuth2 password flow, JWT access (15 min) + refresh (7 d) rotation with reuse detection | V2.1, V3.5 |
| MFA | TOTP (RFC 6238), QR enrollment, 10 backup codes | V2.5 |
| Authorization | RBAC: `admin / analyst / viewer`; enforced in FastAPI dependency + re-checked in frontend routes | V4.1 |
| Session mgmt | Refresh-token rotation, device list, revoke-all | V3.3 |
| Input validation | Pydantic v2 strict schemas + parameterized SQL (SQLAlchemy) | V5.1–5.3 |
| Rate limiting | Redis sliding-window: 100 req/min/IP, 5/min on /auth/login | V4.2 (partial), brute-force defense |
| Audit log | Append-only `audit_events` table, hash-chained (each row includes SHA-256 of previous row), immutability enforced at DB role level | V7.1–7.4 |
| Security headers | CSP (nonce-based), HSTS, X-Frame-Options DENY, Referrer-Policy | V14.4 |
| Secrets | .env + GitHub Secrets; Gitleaks in CI; no secret ever in code | V6.1 |
| Dependency hygiene | pip-audit + npm audit + Dependabot + Trivy image scan | A03 Supply Chain (Top 10:2025) |

## 3. Architecture

```
┌─────────────────────────────┐        ┌──────────────────────────────┐
│  Next.js 16 (frontend)      │  HTTPS │  FastAPI (backend)           │
│  - App Router, TS, Tailwind │◄──────►│  - OAuth2 + JWT + MFA        │
│  - Auth context, charts     │  JSON  │  - RBAC dependency           │
│  - WebSocket alert feed     │        │  - Services: findings, logs, │
└─────────────────────────────┘        │    audit, exporters          │
                                       └──────┬───────────┬───────────┘
                                              │           │
                                    ┌─────────▼───┐   ┌───▼──────┐
                                    │ PostgreSQL  │   │  Redis   │
                                    │ 18 (data +  │   │ (rate    │
                                    │ hash-chained│   │  limits, │
                                    │ audit log)  │   │  cache)  │
                                    └─────────────┘   └──────────┘
```

## 4. Security Posture Summary (verify in Phase 6/9)

- ASVS **Level 2** target (documented, requirement-ID-traced).
- OWASP Top 10:2025 — a mitigation table covering A01–A10 lives in `docs/THREAT_MODEL.md`.
- CI security gates block merge on High+ findings (Semgrep, Trivy, pip-audit).
- Threat model: STRIDE, 12 threats, each with mitigation status.

## 5. What "Done" Means (Definition of Done for the whole project)

1. All 10 phase acceptance criteria checked.
2. Live demo deployed (Fly.io free tier or Railway) with seeded demo data.
3. CI green, coverage ≥ 70% backend / ≥ 60% frontend, security scans clean.
4. `docs/THREAT_MODEL.md` complete.
5. LinkedIn launch post published (see `docs/LINKEDIN_POSTS.md`).
