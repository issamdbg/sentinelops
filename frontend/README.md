# SentinelOps Frontend

Next.js 16 (App Router) + React 19 + TypeScript dashboard for SentinelOps — a self-hosted security posture console for assets, vulnerability findings, detection alerts, audit review and account security.

## Quick start

```bash
cp .env.example .env.local      # NEXT_PUBLIC_API_URL=http://localhost:8000
npm ci
npm run dev                     # http://localhost:3000
```

The backend must be running and `NEXT_PUBLIC_API_URL` must point at its public origin. `NEXT_PUBLIC_*` values are inlined at build time, so rebuild the app (or Docker image) when changing the API URL.

For a full local stack with PostgreSQL 18 and Redis 8, use the root [`docker-compose.yml`](../docker-compose.yml) instead.

## Routes

| Route | Access | Highlights |
|---|---|---|
| `/login` | public | Password step → optional MFA challenge (TOTP or backup code), rate-limit/error feedback, safe `next` redirect |
| `/dashboard` | any user | KPI cards, 14-day findings trend, severity donut, top-risk assets, OWASP distribution, live alert feed over WebSocket, recent alerts |
| `/findings` | any user (write: analyst/admin, delete: admin) | Paginated/filterable table, detail drawer with guarded state transitions, create finding, Trivy/ZAP/generic import, CSV export |
| `/assets` | any user (write: analyst/admin) | Paginated/filterable inventory, create/edit modal, soft delete, per-asset ingestion API key rotate/revoke (secret shown once) |
| `/alerts` | any user (ack: analyst/admin) | Filters (rule, severity, acknowledgement, time window), acknowledge action, CSV export |
| `/audit` | admin | Audit trail table with expandable payloads, filters, `Verify chain` result banner, CSV export (non-admins see an access-denied screen) |
| `/settings` | any user | Profile refresh, TOTP MFA enrolment with QR code + one-time backup codes, MFA disable with password, active sessions, logout / logout-all |

`proxy.ts` (Next.js 16's replacement for `middleware.ts`) checks the non-secret `so_session=1` cookie only to redirect visitors between `/login`, `/` and protected routes without flashing protected UI. It is **not** an authorization control — every API request is validated server-side.

## Auth model

- **Access token:** kept only in module memory (`lib/api-client.ts`) and sent as `Authorization: Bearer …`.
- **Refresh token:** stored in `localStorage` under `so_refresh_token` so a reload can restore the session; backend rotation and reuse detection limit replay. The XSS trade-off is documented in [`docs/THREAT_MODEL.md`](../docs/THREAT_MODEL.md).
- **Single-flight refresh:** concurrent 401 responses share one `POST /api/v1/auth/refresh` promise; requests whose 401 arrives after a rotation retry once with the new access token.
- **Session marker:** `so_session=1` cookie (no authority) mirrors "has a stored refresh token" for `proxy.ts`.
- **Failure handling:** a failed refresh clears tokens/cookie, emits an auth event and sends the user to `/login` with a one-shot session-expired notice.

## Project structure

```
app/
  layout.tsx            Root layout, metadata, AuthProvider + ToastProvider
  page.tsx              Redirects / to /dashboard
  error.tsx             Route error boundary
  not-found.tsx         404 page
  login/                Branded login + MFA challenge
  (app)/
    layout.tsx          Authenticated shell wrapper
    dashboard/          KPIs, charts, live alert feed
    findings/           Table, drawer, create/import modals
    assets/             Inventory, asset form, API-key modal
    alerts/             Alert triage table
    audit/              Admin audit trail + chain verification
    settings/           Profile, MFA enrolment, sessions
components/             AppShell, Sidebar, Topbar, Table, Pagination,
                        Modal, Drawer, ConfirmDialog, Toast, charts, feedback
lib/
  api-client.ts         Typed fetch client, token storage, refresh queue, downloads
  auth-context.tsx      Session bootstrap and auth actions
  use-alert-socket.ts   WebSocket hook with reconnect/backoff and ping frames
  roles.ts              UI capability helpers mirroring backend RBAC
  format.ts             UTC dates, CVSS/severity, SLA, OWASP and rule labels
  types.ts              TypeScript mirrors of API schemas
  clipboard.ts          Clipboard helper with fallback
proxy.ts                Cookie-based route redirects
tests/                  Vitest unit tests (api-client, roles, format)
```

## Security configuration

- `next.config.ts` sets `output: "standalone"`, hides `X-Powered-By`, and sends CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy: no-referrer`, COOP, `Permissions-Policy` and `X-DNS-Prefetch-Control`. The CSP allows `'unsafe-inline'` for Next.js hydration and styles, and `'unsafe-eval'` only in development (`npm run dev`); a nonce-based CSP is listed as future hardening in the threat model.
- No raw HTML rendering (`dangerouslySetInnerHTML` is not used); React escaping and strict TypeScript (`strict: true`) apply throughout.
- Role checks only hide or show UI; the FastAPI backend enforces RBAC on every endpoint.
- CSV exports are generated by the backend with spreadsheet formula neutralisation.

## Scripts

```bash
npm run lint        # ESLint (Next.js core-web-vitals + TypeScript rules)
npm run typecheck   # tsc --noEmit
npm test            # Vitest unit tests (25 tests)
npm run build       # Production build (standalone output)
npm run dev         # Development server on http://localhost:3000
```

All four quality commands pass locally. There is no React Testing Library suite or Playwright E2E in this repository; see [`docs/06-PHASE-TESTING-SAST.md`](../docs/06-PHASE-TESTING-SAST.md) for the test inventory and gaps.

## Docker

`Dockerfile` is a multi-stage `node:22-alpine` build: locked dependency install → `next build` with the `NEXT_PUBLIC_API_URL` build arg → minimal runtime copying the standalone bundle, static assets and `public/`, running as non-root `nextjs` (uid/gid 1001) on port 3000. The root Compose service runs it read-only with `tmpfs` mounts for `/tmp` and `/app/.next/cache`.
