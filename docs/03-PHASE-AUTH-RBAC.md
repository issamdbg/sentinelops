# Phase 3 — Authentication, JWT Rotation, MFA, RBAC & Audit Trail

**Goal:** Production-grade auth. This phase is the #1 thing security hiring managers will read in your code.

## Tasks

### 3.1 Password & Account Security (ASVS V2)
- Argon2id hashing (`argon2-cffi`, time_cost=3, memory 64 MB) — never bcrypt-md5, never sha256.
- Password policy: min 12 chars, checked against top-10k common-password list.
- Login rate limit: 5 attempts / min / IP + 15 / hour / account (Redis).
- Generic error message on bad login (`invalid credentials`) — no user enumeration.
- Account lockout notification logged to audit.

### 3.2 JWT Access + Refresh Rotation (ASVS V3)
- Access token: JWT, HS256, 15 min, claims `sub, role, jti, exp, iat`.
- Refresh token: 7 days, stored **hashed** (SHA-256) in `refresh_tokens`, single-use.
- **Rotation with reuse detection:** on refresh, old token is marked `revoked_at`, `replaced_by` set; if a revoked token is ever presented → revoke ALL user sessions (assumed theft) + audit event.
- `POST /auth/logout`, `POST /auth/logout-all`, `GET /auth/sessions` (device list).

### 3.3 TOTP MFA (ASVS V2.5)
- `POST /auth/mfa/enroll` → returns provisioning URI; frontend renders QR.
- Login flow: password ok + `mfa_required=true` → second call with 6-digit code or backup code.
- 10 single-use backup codes generated, shown once, stored Argon2-hashed.

### 3.4 RBAC (ASVS V4.1)
| Capability | admin | analyst | viewer |
|---|---|---|---|
| View dashboard/findings/logs | ✅ | ✅ | ✅ |
| Create/update assets, findings triage | ✅ | ✅ | ❌ |
| Upload scans / ingest logs | ✅ | ✅ | ❌ |
| Manage users, delete data, export audit | ✅ | ❌ | ❌ |

- Implement as `require_role("admin")` FastAPI dependency; **also verify permission in the service layer** (defense in depth).
- Frontend: route guards + role-hiding of UI actions.

### 3.5 Hash-Chained Audit Log (ASVS V7 — the showpiece)
- Every mutating request writes `audit_events` via middleware: actor, action, entity, diff (before/after JSON), IP, timestamp.
- `entry_hash = SHA-256(prev_hash || canonical_json(entry))` — append-only chain.
- `GET /audit?entity_id=` (admin only) + `GET /audit/verify` that walks the chain and reports the first broken hash (tamper detection).
- DB role grants INSERT+SELECT only on audit table (no UPDATE/DELETE) — document in `alembic` migration comment.

## Acceptance Criteria

- [ ] Login → access+refresh issued; `GET /assets` with access token → 200; without → 401.
- [ ] Expired access token → 401; valid refresh → new pair; reusing the OLD refresh → all sessions revoked + 401.
- [ ] MFA enrollment + TOTP login round-trip passes (test uses `pyotp` to compute codes).
- [ ] Viewer role calling `POST /assets` → 403 (test with all three roles).
- [ ] 6 rapid failed logins → 429 with Retry-After.
- [ ] Tamper test: manually UPDATE one audit row in psql → `GET /audit/verify` reports break at that id.
- [ ] `pytest tests/test_auth* tests/test_rbac* tests/test_audit*` green.

## Test Commands

```bash
cd backend && pytest tests/test_auth.py tests/test_mfa.py tests/test_rbac.py tests/test_audit.py -q
# Manual: swagger /docs → try each endpoint under each role
```
