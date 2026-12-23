# Implementation Notes 03 — Authentication, JWT Rotation, MFA, RBAC & Audit Trail

> All items below are implemented and covered by `backend/tests/` (`test_api_auth.py`, `test_refresh_reuse_revokes_family.py`, `test_login_no_user_enumeration.py`, `test_viewer_cannot_mutate.py`, `test_audit_chain_detects_tamper.py`, `test_audit_table_immutable.py`).

## 1. Passwords and account security

- **Hashing** (`app/security.py`): Argon2id via `argon2-cffi`, parameters `time_cost=3`, `memory_cost=65536` (64 MiB), `parallelism=4`, 32-byte hash, 16-byte salt. Hashes are self-describing (`$argon2id$...`) and verified by the library; malformed hashes fail closed.
- **Policy** (`validate_password`):
  - 12–128 characters;
  - not in the bundled top-10,000 common-password list (`app/data/common_passwords.txt`), lower-cased, including a common base word with trailing digits/symbols stripped (so `password1234` is rejected);
  - must not contain the email local part (≥4 chars);
  - at least 4 distinct characters.
  Applied on bootstrap and user creation (`BootstrapRequest`, `UserCreate` in `schemas.py`).
- **No user enumeration** (`auth.py:login`):
  - unknown email and wrong password both return `401 {"detail": "invalid credentials"}`;
  - unknown accounts still run an Argon2id verification against a pre-computed dummy hash (`verify_password(password, None)`), equalising timing;
  - `test_login_no_user_enumeration.py` asserts identical status/detail and comparable median timing.
- **Rate limiting on login**: sliding windows per IP (5/min) and per account key (15/hour, hashed account identifier). Hits are recorded before password verification, so failed attempts count. Exceeded limits return `429` with `Retry-After`, and write `auth.login_rate_limited` to the audit trail.
- **Account state**: inactive users are rejected at login (`401`) and on every authenticated request (`get_current_user` reloads the user from the database and checks `is_active`, so deactivation takes effect immediately even for unexpired access tokens).

## 2. JWT access tokens and MFA challenge tokens

- Algorithm: **HS256 only** (`JWT_ALGORITHM = "HS256"`); `decode_token` passes `algorithms=[JWT_ALGORITHM]` and requires `exp`, `iat`, `sub`, `jti`, `type` claims.
- Access token: 15 minutes default (`JWT_ACCESS_TTL_MIN`), claims `sub` (user id), `role`, `jti` (16 random bytes hex), `type: "access"`, `iat`, `exp`.
- MFA challenge token: 5 minutes default (`MFA_TOKEN_TTL_SEC`), `type: "mfa"`, only accepted by `POST /auth/mfa/verify`. `decode_token(..., expected_type=...)` rejects type confusion in both directions (tested).
- Production secret guard (`config.py`): when `ENVIRONMENT` is `production`/`prod`, `JWT_SECRET` must be at least 32 characters and must not contain `change-me`, `insecure`, `dev-only` or `secret`; otherwise the app refuses to start.
- Client IP is taken from `request.client.host` (`deps.client_ip`). Uvicorn runs with `--proxy-headers` in the container; in production, place a TLS reverse proxy in front and set `--forwarded-allow-ips` to that proxy's address so audit rows and per-IP rate limits reflect the real client. When the API is reached through Docker's host port mapping without a forwarding proxy, per-IP limits see the Docker gateway address (account-level limits still apply per user).

## 3. Refresh tokens: rotation and reuse detection

- **Format**: 48 random bytes (`secrets.token_urlsafe`), URL-safe string; only the SHA-256 hex digest is stored (`refresh_tokens.token_hash`, unique).
- **Session record**: `id`, `user_id`, `ip`, `user_agent` (truncated), `created_at`, `expires_at` (7 days default), `revoked_at`, `replaced_by`.
- **Login / refresh issue** a new session row (`_issue_session`) and return `{access_token, refresh_token, token_type: "bearer", expires_in, user}`.
- **Rotation** (`POST /auth/refresh`):
  1. Rate limited per IP (60/min).
  2. Unknown token hash → `401 invalid refresh token`.
  3. **If the stored row is already revoked**: this is a replay → revoke **all** active refresh tokens for that user, set every active row's `revoked_at`, append `auth.refresh_reuse_detected` with `sessions_revoked` count, commit, and return `401` ("refresh token reuse detected; all sessions revoked"). `test_refresh_reuse_revokes_family.py` verifies both the rotated successor and an unrelated session are dead.
  4. Expired → mark revoked, `401`.
  5. Inactive/missing user → revoke, `401`.
  6. Otherwise issue a successor session, mark the presented row `revoked_at=now`, `replaced_by=<new id>`, audit `auth.refresh`, return the new pair.
- **Sessions** (`GET /auth/sessions`): returns active (not revoked, unexpired) sessions newest-first with `current: true` on the newest. `POST /auth/logout` revokes a specific `refresh_token` if supplied, otherwise revokes all active sessions as a safe default; `POST /auth/logout-all` revokes all. Both audit `auth.logout` / `auth.logout_all`.
- Note: access tokens are stateless until expiry (≤15 min); logout/revocation blocks refresh immediately, and deactivated users are rejected on every request because the user row is re-checked.

## 4. Multi-factor authentication (TOTP + backup codes)

- **Enrol** (`POST /auth/mfa/enroll`, authenticated): generates a base32 TOTP secret (`pyotp.random_base32()`), stores it in `totp_pending_secret` until confirmed, returns `secret` and `provisioning_uri` (`otpauth://totp/SentinelOps:<email>?...`).
- **Confirm** (`POST /auth/mfa/confirm`, `{"code": "123456"}`): verifies a 6-digit TOTP with ±1 step window (`valid_window=1`); on success moves the secret to `totp_secret`, sets `totp_enabled=true`, generates **10 backup codes** (`XXXX-XXXX`, unambiguous alphabet), stores only Argon2id hashes and returns the plaintext codes once. Re-confirming an enabled account returns `422`.
- **Login flow**:
  1. `POST /auth/login` with email/password → if MFA enabled, returns `{mfa_required: true, mfa_token}` instead of tokens.
  2. `POST /auth/mfa/verify` with `{mfa_token, code}`: accepts either a valid TOTP or a single-use backup code (`consume_backup_code` normalises input, checks Argon2id hashes, removes the used hash). The endpoint is rate limited to 10 attempts/minute per IP. On success it issues tokens and audits `auth.login` with `mfa: true` and `backup_code: true|false`; wrong codes are audited as `auth.mfa_failed`. Invalid/expired challenge token or wrong code → `401`.
  - `POST /auth/token` (OAuth2 password form, hidden from OpenAPI) refuses MFA-enabled accounts (`401`) because the form cannot carry a second factor.
- **Disable** (`POST /auth/mfa/disable`, `{"password": ...}`): requires the current password (Argon2id verify); clears TOTP state and backup codes, audits `auth.mfa_disabled`.
- Backup codes are single-use: replaying a consumed code returns `401` (tested).

## 5. RBAC matrix

`require_role(*roles)` dependency checks the role stored in the database (via `get_current_user`), not the JWT claim alone. `viewer` is read-only.

| Capability | viewer | analyst | admin |
|---|---|---|---|
| Read assets, findings, alerts, logs, stats, own sessions/profile | ✅ | ✅ | ✅ |
| Export findings/alerts CSV | ✅ | ✅ | ✅ |
| Create/update/soft-delete assets; rotate/revoke ingestion keys | ❌ 403 | ✅ | ✅ |
| Create findings; transition finding state; delete finding | ❌ 403 | create/transition | ✅ delete too |
| Run Trivy/ZAP/generic imports | ❌ 403 | ✅ | ✅ |
| Acknowledge alerts | ❌ 403 | ✅ | ✅ |
| Enrol/disable own MFA, view own sessions, logout | ✅ | ✅ | ✅ |
| List/create/update users | ❌ 403 | ❌ 403 | ✅ |
| Read audit trail, verify chain, export audit CSV | ❌ 403 | ❌ 403 | ✅ |

Extra safeguards:

- Admin self-protection: an admin cannot set `is_active=false` on themselves or demote their own role (`422`).
- Duplicate email creation returns `409` (case-insensitive check).
- `POST /auth/bootstrap` is public only while zero users exist; afterwards it returns `403`.
- `tests/test_viewer_cannot_mutate.py` calls every mutating endpoint as a viewer and asserts `403`, and `test_rbac_matrix` covers analyst restrictions.

## 6. Audit trail

- **Model**: `audit_events` stores actor id/email, action, entity type/id, JSON diff, IP, `created_at`, 32-byte `prev_hash`, 32-byte `entry_hash`, and the canonical JSON payload verbatim (`entry_payload`).
- **Hash**: `entry_hash = SHA-256(prev_hash || canonical_json(payload))`, where `canonical_json` uses sorted keys, compact separators and UTF-8 (`services/audit_chain.py`). Genesis `prev_hash` is 32 zero bytes.
- **Append**: `append_audit` reads the latest `entry_hash`, computes the new row, adds and flushes it (not committed) inside an `asyncio.Lock` and, on PostgreSQL, a transaction-scoped **advisory lock** (`pg_advisory_xact_lock(0x5E17A0D1)`) so concurrent API workers cannot fork the chain. `write_audit` in routers supplies actor/IP; callers commit the same transaction as the business change.
- **Verify** (`GET /audit/verify`, admin): walks the full chain in id order, checking (1) `prev_hash` linkage, (2) that the stored payload text equals canonical JSON reconstructed from the row's columns, and (3) that recomputing the hash matches `entry_hash`. Returns `{valid, checked, total, first_broken_id, reason}`. It never mutates data. `test_audit_chain_detects_tamper.py` mutates a row and asserts the first broken id and reason; `test_services.py` covers round-trip and tamper at the service level.
- **Immutability**: there is no `PATCH`/`PUT`/`DELETE` route under `/api/v1/audit` (asserted from the OpenAPI schema in `test_audit_table_immutable.py`). The initial migration documents the PostgreSQL `REVOKE UPDATE, DELETE` grant for a non-owner application role; enforcing it at runtime requires provisioning that role, and the environment-gated test `test_audit_update_denied_for_app_role` runs when `SENTINELOPS_TEST_DB_ROLE=1` is set against PostgreSQL.
- **Audited actions** (complete list in code): `auth.bootstrap`, `auth.login`, `auth.login_failed`, `auth.login_rate_limited`, `auth.mfa_failed`, `auth.mfa_enabled`, `auth.mfa_disabled`, `auth.refresh`, `auth.refresh_reuse_detected`, `auth.logout`, `auth.logout_all`, `user.create`, `user.update`, `asset.create`, `asset.update`, `asset.soft_delete`, `asset.api_key_rotate`, `asset.api_key_revoke`, `finding.create`, `finding.state_change`, `finding.delete`, `import.create` (diff carries `scanner` + counts), `logs.ingest`, `logs.ingest_denied`, `alert.acknowledge`, `system.seed`.
- **Access**: `GET /audit` supports `action`, `entity_type`, `entity_id`, `search` (actor/action/entity), pagination; `GET /audit/export.csv` exports with formula-injection protection. Audit is admin-only.

## 7. Rate limiting implementation

`app/rate_limit.py` implements a `RateLimiter` with two backends:

- **Redis** (`redis.asyncio`): sorted-set sliding window per key updated with a transactional pipeline (`ZREMRANGEBYSCORE`, `ZADD` with unique member, `ZCARD`, `EXPIRE`), giving exact windows with no boundary burst; returns `allowed`, `remaining`, `retry_after`.
- **In-memory fallback**: deque of timestamps per key used when `REDIS_URL=memory://` or when Redis errors occur; on a Redis failure the limiter switches to the local store for 30 seconds before retrying Redis. This keeps local dev and tests functional and lets the API degrade rather than fail open; the fallback is per-process and resets on restart, which is documented as a residual risk for multi-worker deployments (use Redis in production).

`test_login_rate_limit_returns_429_with_retry_after` verifies the 6th failed login in a 5/min window returns `429` with `Retry-After ≥ 1` and the expected detail.
