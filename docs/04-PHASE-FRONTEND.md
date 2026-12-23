# Implementation Notes 04 — Next.js 16 Dashboard

> Kept under the original `04-PHASE-FRONTEND.md` filename for link stability; this document describes the frontend that exists in `frontend/`.

## 1. Stack & structure

- **Next.js 16.5** App Router, **React 19.3**, **TypeScript 5.9** (`strict: true`), **Tailwind CSS 4**, **Recharts 3** for charts, **qrcode.react** for TOTP QR codes, **lucide-react** icons.
- Build output is `standalone` (`next.config.ts`), which the Docker image copies directly.
- `proxy.ts` is Next.js 16's replacement for `middleware.ts`; it performs lightweight redirects based on the non-secret `so_session=1` cookie. It is not an authorization boundary.

| Path | Purpose |
|---|---|
| `app/layout.tsx` | Root layout, metadata/robots, `AuthProvider`, `ToastProvider` |
| `app/page.tsx` | Redirects `/` to `/dashboard` (proxy normally handles it first) |
| `app/login/page.tsx`, `LoginView.tsx` | Branded login, MFA challenge step, safe `next` redirect |
| `app/(app)/layout.tsx`, `components/AppShell.tsx` | Authenticated shell: loading/auth guard, sidebar, topbar |
| `app/(app)/dashboard/page.tsx` | KPIs and charts from `/stats/summary`, live alert feed |
| `app/(app)/findings/` | Table page, `FindingDrawer`, `FindingFormModal`, `ImportModal` |
| `app/(app)/assets/` | Inventory page, `AssetFormModal`, `ApiKeyModal` |
| `app/(app)/alerts/page.tsx` | Alert triage table, filters, acknowledge, CSV export |
| `app/(app)/audit/page.tsx` | Admin audit trail, payload expansion, chain verify, CSV export |
| `app/(app)/settings/` | Profile, `MfaSection`, `DisableMfaModal`, sessions, logout/logout-all |
| `app/error.tsx`, `app/not-found.tsx` | Error boundary and 404 page |
| `components/` | Shell (`AppShell`, `Sidebar`, `Topbar`), data (`Table`, `Pagination`, `ChartCard`, `StatCard`, `Badge`), overlays (`Modal`, `Drawer`, `ConfirmDialog`, `Toast`), forms (`FormField`), states (`Skeleton`, `Feedback`), `useDialog` focus-trap hook |
| `lib/` | `api-client.ts`, `auth-context.tsx`, `use-alert-socket.ts`, `roles.ts`, `format.ts`, `types.ts`, `clipboard.ts` |
| `tests/` | Vitest unit suites for the API client, role helpers and formatters |

## 2. Authentication & session handling

- **Access token** lives only in module memory in `lib/api-client.ts` and is attached as `Authorization: Bearer …` per request. It is never written to web storage.
- **Refresh token** is persisted in `localStorage` (`so_refresh_token`) so a page reload can restore the session through `POST /api/v1/auth/refresh`. The backend rotates it on every use and revokes the whole session family on reuse.
- **Single-flight refresh queue:** `refreshAccessToken()` shares one in-flight promise across concurrent callers. `authorizedFetch` retries an authenticated request once after a 401; if another request already rotated the token, it retries with the new in-memory token without issuing a second refresh. An `authEpoch` counter discards refreshes that complete after a logout/login.
- **Session marker cookie:** `so_session=1` (`SameSite=Lax`, `Secure` on HTTPS, 7-day `Max-Age`) carries no authority. `proxy.ts` uses it to send logged-out visitors to `/login?next=…` and logged-in visitors away from `/login`.
- **`AuthProvider` (`lib/auth-context.tsx`):** restores the session once on boot by calling `refreshAccessToken()`; subscribes to auth events so login, MFA verification, background rotation, failed refresh and logout all update React state. A failed refresh clears tokens and routes to `/login` with a one-shot notice explaining the session expired or was revoked. Explicit logout always clears local state even if the API call fails.
- **Login flow:** email/password → if the API returns `mfa_required`, a second step collects a TOTP or backup code and calls `/auth/mfa/verify`. `next` query targets are restricted to same-origin paths starting with `/` (not `//` and not `/login`).
- **Role-aware UI:** `lib/roles.ts` mirrors the backend RBAC matrix. Viewers see no create/edit/delete/import/acknowledge controls; only admins see the Audit Trail navigation item and delete finding / user owner controls. Hiding controls is UX only — the API still enforces every permission.

## 3. Routes & behaviour

### `/login`
Split-screen branded page with email/password form (show/hide password), MFA challenge step, inline error banner, rate-limit messages with `Retry-After`, and the session-ended notice from `AuthProvider`.

### `/dashboard`
- Five KPI cards: total assets, open findings, SLA breaches (+ MTTR), critical open, alerts in 24h (+ unacknowledged).
- Charts (Recharts): 14-day findings-over-time area chart, open-findings-by-severity donut, top-risk assets bar chart, OWASP Top 10:2025 distribution bars.
- **Live alert feed:** `lib/use-alert-socket.ts` connects to `WS /api/v1/ws/alerts?token=<access>` with exponential backoff + jitter (1 s → 30 s cap), 25 s ping frames, status badge (`connecting` / `live` / `reconnecting` / `offline`) and cleanup on token change or unmount. Incoming alerts prepend to the feed, raise a toast, and schedule a debounced silent stats refresh.
- Silent stats refresh every 60 s while the tab is visible; manual refresh button; skeleton and error/retry states.

### `/findings`
Server-paginated table (20 per page) with debounced search, severity, state, OWASP category, asset and overdue filters, plus sort options (risk, CVSS, SLA due soonest, newest/oldest). Row drawer shows full finding details and allowed state transitions (`nextStates(finding.state)`, matching the backend state machine); create finding modal; import modal for Trivy, ZAP and generic JSON; admin-only delete with confirmation; CSV export through `downloadFile()` which forwards the bearer token and handles refresh.

### `/assets`
Server-paginated inventory with debounced search, criticality and tag filters, and deep-link `?search=` support from the dashboard. Create/edit modal (hostname, private IP, criticality, environment, owner, tags, notes), soft delete with confirmation, and per-asset ingestion key modal: rotate shows the new `so_…` key once in full with a copy button (clipboard helper with fallback), revoke requires confirmation. Only admins can load the user list for owner labels; analysts can still manage assets.

### `/alerts`
Paginated alert table (25 per page) filterable by rule (R1–R4), severity, acknowledgement state and time window (1 h – 90 days). Details summary, severity/rule badges, acknowledge button for analyst/admin with optimistic refresh and toast feedback, CSV export for the current filters.

### `/audit`
Admin-only workspace: non-admin users see an access-denied screen. Server-paginated table (25 per page) with debounced search/action/entity-type filters, expandable rows showing the actor, IP, diff/JSON payload and hash fields, **Verify chain** button calling `GET /api/v1/audit/verify` and rendering a valid banner or the first broken entry with its reason, and CSV export. Action and entity-type inputs offer suggestions from known audit actions while still accepting free text.

### `/settings`
Profile card from `GET /auth/me` with refresh; `MfaSection` handles enrol (copyable secret + QR code rendered from the `otpauth://` URI), confirm with a 6-digit code, one-time backup-code display with copy-all and `.txt` download, and disable via password modal; active session list from `GET /auth/sessions` with current-session indicator, relative expiry and timestamps; logout and logout-all (confirmation dialog) actions.

## 4. Security configuration

`next.config.ts` adds headers on every route:

- `Content-Security-Policy`: `default-src 'self'`, `base-uri 'self'`, `form-action 'self'`, `frame-ancestors 'none'`, `object-src 'none'`, `img-src 'self' data: blob:`, `font-src 'self' data:`, `style-src 'self' 'unsafe-inline'`, `script-src 'self' 'unsafe-inline'` (`'unsafe-eval'` is appended only in development), `connect-src` limited to self + the configured API/WS origins, `worker-src 'self' blob:`, `manifest-src 'self'`.
- `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Permissions-Policy` disabling camera/microphone/geolocation/payment/USB, `X-DNS-Prefetch-Control: off`, `poweredByHeader: false`.
- No `dangerouslySetInnerHTML`; React escaping is used everywhere. The API client builds query strings with `URLSearchParams` and never interpolates user input into HTML.

Residual risks (see [`THREAT_MODEL.md`](THREAT_MODEL.md)): refresh token readable from `localStorage` if XSS occurs; CSP needs `'unsafe-inline'` for Next.js hydration scripts (no nonce yet); WebSocket access token travels in the query string.

## 5. Tests & verification

- `frontend/vitest.config.mts` runs Vitest in the **node** environment (no jsdom browser globals; the API-client suite supplies in-memory storage/fetch doubles). **25 tests in 3 suites** cover the refresh queue/token handling/downloads (`tests/api-client.test.ts`), role capabilities (`tests/roles.test.ts`) and formatters (`tests/format.test.ts`).
- Verified in this repository snapshot:
  - `npm run lint` → clean (ESLint 9 with `eslint-config-next` core-web-vitals + TypeScript rules; React 19 `set-state-in-effect` rule satisfied).
  - `npm run typecheck` → clean.
  - `npm test` → 3 files, 25 tests passed.
  - `npm run build` → production build succeeds, 9 static routes + proxy.
- Not present: React Testing Library component tests, Playwright browser E2E, accessibility automation or Lighthouse checks. UI verification relies on the commands above and the manual walkthrough in [`10-PHASE-LAUNCH.md`](10-PHASE-LAUNCH.md).
