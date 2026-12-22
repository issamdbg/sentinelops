# Phase 4 — Frontend: Next.js 16 Dashboard

**Goal:** A polished, type-safe Next.js 16 (App Router) frontend that makes recruiters stop scrolling.

## Tasks

### 4.1 Foundation
- Next.js 16 App Router + TypeScript strict + Tailwind.
- `lib/api-client.ts`: typed client, auto-attaches access token, transparent refresh on 401 (queue concurrent requests during refresh), CSRF-safe.
- `lib/auth-context.tsx`: React context — login, mfa step, logout, role, session list.
- Route group `(protected)` with server-side guard; `middleware.ts` redirects unauthenticated to `/login`.
- Error boundary + empty states + loading skeletons (recruiters notice polish).

### 4.2 Pages
| Route | Content |
|---|---|
| `/login` | Login + MFA step, branded |
| `/dashboard` | KPI cards, findings-over-time line chart, severity donut, top-risk assets bar, live alert feed (WebSocket) |
| `/findings` | Server-paginated table, filters (severity/state/OWASP/asset), row → detail drawer, state-transition buttons per RBAC, CSV export button |
| `/assets` | Asset table + create/edit modal (criticality, tags) |
| `/alerts` | Detection alert list, acknowledge action |
| `/audit` (admin) | Audit table + "verify chain integrity" button with pass/break banner |
| `/settings` | MFA enrollment QR, sessions list, logout-all |

### 4.3 Quality & A11y
- Charts: **Recharts** (React 19 compatible).
- All forms validated client-side mirroring backend Pydantic rules.
- Keyboard-navigable tables, focus rings, `aria-label`s (mention in README).
- API polling/W-S handling with reconnect backoff.

## Acceptance Criteria

- [ ] Full user journey in browser: login → MFA → dashboard → triage a finding → see audit entry as admin.
- [ ] Viewer login: triage buttons hidden; direct `fetch POST` from console → 403 toast.
- [ ] Kill backend mid-session → auto-refresh flow works; token theft test (replay old refresh) → redirected to login with "sessions revoked".
- [ ] `npm run build` zero type errors; `npm run lint` clean.
- [ ] Lighthouse ≥ 90 accessibility on dashboard (screenshot for LinkedIn).

## Test Commands

```bash
cd frontend && npm run build && npm run lint
cd frontend && npx vitest run            # unit: api-client refresh queue, role guards
cd frontend && npx playwright test       # e2e: login → dashboard → triage flow
```
