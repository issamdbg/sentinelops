# Phase 6 — Testing & Security Scanning (SAST/SCA)

**Goal:** Proof that you test like an engineer and secure like a security engineer. Coverage badge + clean security scans = merge gates in Phase 7.

## 6.1 Test Pyramid

| Layer | Tool | Target | What to cover |
|---|---|---|---|
| Backend unit | pytest | ≥70% line, ≥60% branch | services (rules, dedup, SLA, audit chain), RBAC matrix |
| Backend integration | pytest + testcontainers-postgres | all endpoints | CRUD, auth flows, refresh-reuse, MFA, rate limits (fakeredis) |
| Frontend unit | Vitest + React Testing Library | ≥60% | api-client refresh queue, guards, form validation |
| E2E | Playwright | 4 critical paths | login+MFA → dashboard; triage; import scan; viewer 403 |
| Security regression | pytest + `schemathesis` | schema fuzz | property-based fuzzing of all endpoints against OpenAPI |

## 6.2 Security Regression Tests (write these explicitly — they impress)

- `test_no_public_ip_accepted.py`
- `test_refresh_reuse_revokes_family.py`
- `test_audit_chain_detects_tamper.py`
- `test_viewer_cannot_mutate.py` (parametrized over all mutating endpoints)
- `test_login_no_user_enumeration.py` (assert identical response + timing within 20%)
- `test_audit_table_immutable.py` (attempt UPDATE as app role → permission denied)

## 6.3 SAST / SCA / Secret Scanning

| Tool | Scope | Command | Gate |
|---|---|---|---|
| **Semgrep** (`p/owasp-top-ten`, `p/python`, `p/typescript`) | SAST | `semgrep ci --config p/owasp-top-ten` | block on ERROR |
| **Trivy** | deps + container | `trivy fs --severity HIGH,CRITICAL .` | block on HIGH+ |
| **pip-audit** | Python deps | `pip-audit -r requirements.txt` | block on vuln |
| **npm audit** | Node deps | `npm audit --audit-level=high` | block on high |
| **Gitleaks** | secrets | `gitleaks detect --redact` | block on finding |
| **Bandit** | Python SAST secondary | `bandit -r backend/app` | report only |

## Acceptance Criteria

- [ ] `pytest --cov` → backend ≥70%, printed table in CI logs.
- [ ] All 6 security regression tests pass.
- [ ] Schemathesis runs 5 minutes against a seeded instance with zero 5xx crashes.
- [ ] Deliberately commit `aws_key = "AKIA...TEST"` on a scratch branch → Gitleaks blocks the push (screenshot this for LinkedIn — great demo of your pipeline).
- [ ] Add an intentionally vulnerable snippet (`eval(user_input)`) on a scratch branch → Semgrep flags A03/A05-level issue; remove after.
- [ ] Coverage + scan badges render in README.

## Test Commands

```bash
cd backend && pytest --cov=app --cov-branch
cd backend && semgrep ci --config p/owasp-top-ten && trivy fs --severity HIGH,CRITICAL . && pip-audit
cd frontend && npx vitest run && npx playwright test
```
