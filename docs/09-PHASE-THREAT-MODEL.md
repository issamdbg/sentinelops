# Implementation Notes 09 — Threat Model Summary

> The full threat model lives in [`THREAT_MODEL.md`](THREAT_MODEL.md). This page is the short index and records how the model was produced.

## 1. Method

- **Scope**: the self-hosted SentinelOps stack shipped in this repository — Next.js dashboard, FastAPI API, PostgreSQL 18, Redis 8, Docker Compose deployment and the GitHub Actions pipeline.
- **Approach**: STRIDE per element/trust boundary, with an Impact × Likelihood score (1–5 each) used to prioritise treatments. This is a lightweight DREAD-style scoring, not a formal CVSS rating of the platform itself.
- **Data flows**: browser → API over HTTPS/JSON and WSS; log shippers → API with `X-Asset-Key`; API → PostgreSQL and Redis; CI → GitHub runners.

## 2. Trust boundaries

1. **Internet / browser ↔ Next.js web** — untrusted client; non-secret `so_session` cookie only gates UI routing.
2. **Browser ↔ FastAPI API** — bearer JWT or asset ingestion key; every route re-validates identity and role against the database.
3. **Log shippers / scanners ↔ API** — semi-trusted data sources; JSON is parsed defensively and asset keys are scoped to one asset.
4. **API ↔ PostgreSQL / Redis** — internal Docker network; neither port is published on the host in `docker-compose.yml`.
5. **Developer / CI ↔ repository** — Gitleaks, Semgrep, SCA and container jobs gate changes.

## 3. Register summary

The full register in [`THREAT_MODEL.md`](THREAT_MODEL.md) contains 12 threats (T01–T12) covering spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege, each mapped to the concrete control in the codebase and the test or workflow step that proves it. Highlights:

| ID | Threat | Primary mitigation |
|---|---|---|
| T01 | Credential stuffing on `/auth/login` | Argon2id, per-IP and per-account rate limits, timing equalisation, optional TOTP MFA |
| T02 | JWT forgery via weak secret | Production secret guard in `app/config.py`, HS256 pinning, type-claim checks |
| T03 | Refresh-token replay after theft | Hashed single-use refresh tokens, reuse detection revoking all sessions |
| T04 | Privilege escalation / IDOR across roles | Database-backed `require_role` checks on every route; viewer mutation tests |
| T05 | Audit-trail tampering or erasure | Hash chain, verify endpoint, PG advisory lock, documented `REVOKE UPDATE, DELETE` grant |
| T06 | Verbose error leakage | Generic `500` handler, security headers, CSP |
| T07 | Oversized or malformed import payloads | 5 MB body cap, batch-size limit, strict schemas, defensive importer parsing |
| T08 | Log flood with a stolen asset key | Per-asset-key rate limit, key rotation/revocation, R4 rate-anomaly alert |
| T09 | SQL injection | SQLAlchemy parameterised queries only, Semgrep gate |
| T10 | Malicious dependency | pip-audit, npm audit, Trivy, Dependabot, lockfiles |
| T11 | Stored XSS via finding/log content | React escaping, no `dangerouslySetInnerHTML`, CSP, CSV formula neutralisation |
| T12 | Public-demo abuse | Read-only viewer demo role, localhost-bound ports, Compose hardening |

## 4. Residual risks

Tracked in detail in [`THREAT_MODEL.md`](THREAT_MODEL.md) §5. In short: no hosted demo instance is included; access tokens live in browser storage; the WebSocket carries the access token as a query parameter; the default Compose stack connects to PostgreSQL as the owner role (the `REVOKE UPDATE, DELETE` grant is documented but must be applied operationally); the Redis limiter falls back to per-process memory if Redis is unavailable; and R2 country resolution uses an offline fixture table rather than a GeoIP database.

## 5. Verification

The mitigations marked as implemented are backed by the backend tests in `backend/tests/` (see [`06-PHASE-TESTING-SAST.md`](06-PHASE-TESTING-SAST.md)), the Vitest suite in `frontend/tests/`, and the CI jobs in `.github/workflows/ci.yml`. The threat model does not claim a penetration test or third-party audit has been performed.
