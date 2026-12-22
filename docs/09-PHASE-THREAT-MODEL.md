# Phase 9 — Threat Model (STRIDE) & Security Documentation

**Goal:** The document that turns your repo from "project" into "security engineer's project." Hiring managers for security roles *will* read this one first.

## 9.1 Method

- Scope: the deployed SentinelOps stack (frontend, API, PostgreSQL, Redis, CI/CD).
- Diagram: the Phase 0 architecture diagram + trust boundaries (public internet → reverse proxy → app network → data network).
- Framework: **STRIDE per element**; risk = DREAD-style (Impact × Likelihood, 1–5 each).

## 9.2 Threat Register (write all 12 in `docs/THREAT_MODEL.md`)

| ID | Element | STRIDE | Threat | Impact×Likelihood | Mitigation | Status |
|---|---|---|---|---|---|---|
| T01 | Auth | Spoofing | Credential stuffing on /auth/login | 4×4 | Argon2id + rate limit (5/min/IP) + MFA | ✅ |
| T02 | Auth | Spoofing | JWT forgery via weak secret | 5×2 | 64-hex secret, secret rotation procedure, Gitleaks | ✅ |
| T03 | Sessions | Spoofing | Refresh-token replay after theft | 4×3 | Single-use rotation + reuse detection revokes family | ✅ |
| T04 | API | Tampering | IDOR on /findings/{id} | 4×3 | Ownership/role check in service layer; schemathesis fuzz tests | ✅ |
| T05 | Audit | Repudiation | Admin erases audit trail | 5×2 | Hash chain + DB-role immutability + verify endpoint | ✅ |
| T06 | API | Info disclosure | Verbose errors leak stack traces | 3×4 | Global exception handler; 500 = generic; logs server-side only | ✅ |
| T07 | Import | DoS | 100 MB malicious upload | 3×4 | 5 MB body limit, 5k-event cap, async background processing | ✅ |
| T08 | Log API | DoS | Log flood from stolen asset key | 3×3 | Per-key rate limit, key revocation UI, anomaly alert R4 | ✅ |
| T09 | DB | Elevation | SQL injection via filters | 5×2 | SQLAlchemy parameterized only; Semgrep gate blocks string SQL | ✅ |
| T10 | Supply chain | Tampering | Malicious dependency | 4×3 | pip-audit/npm audit/Trivy gates, Dependabot, lockfiles committed | ✅ |
| T11 | Frontend | Tampering | XSS via finding description | 4×3 | React escaping, no dangerouslySetInnerHTML, nonce CSP | ✅ |
| T12 | Deploy | DoS/EoD | Public demo instance abuse | 2×4 | Demo viewer-only account, Cloudflare/Railway edge limits, uptime monitor | ✅ |

*(Status marks are targets — the phase plans above implement each mitigation; leave any honestly-missing item marked ⏳ with a note. Honesty reads better than a perfect table.)*

## 9.3 OWASP Top 10:2025 Mitigation Matrix

Map each of A01–A10 (including the 2025 additions — e.g. Security Misconfiguration and Software Supply Chain Failures) to the concrete SentinelOps control and the file/test proving it. 10 rows, one line each.

## 9.4 Residual Risks & Future Work (write these — shows maturity)

- Single-region deployment; DR/backup strategy = next iteration.
- Anomaly rules are static; ML-based baseline is future work (explicitly out of scope).
- No formal pen-test; recommend ZAP baseline scan against own demo (defensive, self-owned only).

## Acceptance Criteria

- [ ] `docs/THREAT_MODEL.md` contains: diagram, 12 threats with DREAD scores, OWASP matrix, residual risks.
- [ ] Every ✅ mitigation links to a file path AND at least one test name.
- [ ] README links to the threat model prominently.
- [ ] A friend/peer reviews it — incorporate one feedback item and note it in the doc header (collaboration signal).
