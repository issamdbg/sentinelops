# Implementation Notes 07 — CI/CD & Security Gates

> Describes the workflows that exist in `.github/workflows/` today. There is no deployment workflow in this repository; images are built and verified in CI, and deployment is left to the operator (see [`08-PHASE-DOCKER-DEPLOY.md`](08-PHASE-DOCKER-DEPLOY.md)).

## 1. `.github/workflows/ci.yml`

Triggers: push to `main`, every pull request, manual `workflow_dispatch`.
Permissions: `contents: read` only. Concurrency group `ci-<workflow>-<ref>` cancels superseded runs.

| Job | What it runs |
|---|---|
| **backend** | Ubuntu runner with **PostgreSQL 18** (`postgres:18-alpine`) and **Redis 8** (`redis:8-alpine`) service containers with healthchecks. Python 3.12, `pip install -e ".[dev]"`, then: `ruff check app tests scripts` → `alembic upgrade head` → `alembic downgrade base` → `alembic upgrade head` → `python scripts/seed_demo.py --with-alerts --reset` → PostgreSQL/Redis smoke test (real HTTP calls through `TestClient`: `/health`, login as seeded admin, `/api/v1/stats/summary` expecting 50 assets and 300 findings, `/api/v1/audit/verify` expecting `valid: true`) → `pytest --cov=app --cov-branch --cov-report=term --cov-fail-under=75`. |
| **frontend** | Node 22, `npm ci`, `npm run lint` (ESLint), `npm run typecheck` (tsc), `npm test` (Vitest), `npm run build` (Next.js production build). |
| **containers** | Needs `backend` + `frontend`; builds `backend/Dockerfile` and `frontend/Dockerfile` (with a `NEXT_PUBLIC_API_URL` build arg) to prove both images are reproducible. |
| **sast** | Semgrep `1.190.0` with `p/owasp-top-ten`, `p/python`, `p/typescript`, `p/secrets`; blocks on `--severity ERROR --error`; excludes `tests`, `.venv`, `node_modules`, `.next`, `alembic/versions`; scans `backend/app backend/scripts frontend/app frontend/components frontend/lib`. |
| **sca** | `pip-audit --requirement backend/requirements.txt --strict` (pinned runtime deps); `npm audit --omit=dev --audit-level=high`; Trivy filesystem scan (`aquasecurity/trivy-action@v0.36.0`, `CRITICAL,HIGH`, `ignore-unfixed: true`, scanners `vuln,secret,misconfig`, exit code 1, `.trivyignore` consulted). |
| **secrets** | Gitleaks `ghcr.io/gitleaks/gitleaks:v8.30.1` full-history scan (`fetch-depth: 0`) using `.gitleaks.toml` (default rules; allow-list limited to `.env.example`, tests, docs, requirements lockfile). |

The backend unit/integration tests use SQLite in-memory and the in-memory limiter via `tests/conftest.py` so they stay fast and hermetic on any machine; the PostgreSQL 18 + Redis 8 services are exercised by the migration, seed and smoke-test steps in the same job. The `test_audit_update_denied_for_app_role` test is skipped unless `SENTINELOPS_TEST_DB_ROLE=1` is provided against a PostgreSQL database with a restricted application role.

Action versions are pinned to current major tags: `actions/checkout@v7`, `actions/setup-python@v7`, `actions/setup-node@v7`, `docker/setup-buildx-action@v4`, `docker/build-push-action@v7`, `aquasecurity/trivy-action@v0.36.0`.

## 2. `.github/workflows/security-weekly.yml`

Runs every Monday at `06:17 UTC` (`cron: "17 6 * * 1"`) and on `workflow_dispatch`:

- **sca** — pip-audit against `backend/requirements.txt`, `npm audit --omit=dev --audit-level=high`, Trivy filesystem scan.
- **sast** — Semgrep `1.190.0` with the same rule packs and exclusions as CI.
- **secrets** — Gitleaks full-history scan.

A red scheduled run surfaces newly disclosed CVEs or new rule matches without requiring a code change.

## 3. Dependency and contribution hygiene

- **`.github/dependabot.yml`** — weekly updates for pip (`/backend`, grouped dev/prod), npm (`/frontend`, grouped minor/patch), Docker (`/backend`, `/frontend`) and GitHub Actions (grouped), with labels `dependencies` and area labels.
- **`.github/PULL_REQUEST_TEMPLATE.md`** — security checklist (no secrets, validated inputs/parameterised SQL, `require_role` on new routes, `write_audit` on mutations, negative/RBAC tests, CVE review) and verification commands.
- **`.gitleaks.toml`** — extended default ruleset; allow-list paths are limited to documentation, tests and the intentional `.env.example` development placeholder.
- **`.trivyignore`** — empty except for instructions; exceptions require a justification and expiry date.

## 4. Reproducing the gates locally

```bash
# Backend lint and tests
cd backend
.venv/Scripts/python -m ruff check app tests scripts      # Linux/macOS: .venv/bin/python
.venv/Scripts/python -m pytest --cov=app --cov-branch --cov-report=term --cov-fail-under=75

# Semgrep (same packs as CI; uv tool run avoids polluting the venv)
uv tool run --from semgrep==1.190.0 semgrep scan \
  --config p/owasp-top-ten --config p/python --config p/typescript --config p/secrets \
  --severity ERROR --error \
  --exclude tests --exclude .venv --exclude node_modules --exclude .next --exclude alembic/versions \
  backend/app backend/scripts frontend/app frontend/components frontend/lib

# Python dependency audit
uv tool run --from pip-audit pip-audit --requirement backend/requirements.txt --strict

# Frontend
cd frontend
npm ci && npm run lint && npm run typecheck && npm test && npm run build

# Secret scan (requires Docker; no daemon needed for the GitHub-hosted runner)
docker run --rm -v "$PWD:/repo" ghcr.io/gitleaks/gitleaks:v8.30.1 \
  detect --source /repo --config /repo/.gitleaks.toml --verbose --redact --exit-code 1
```

## 5. Known gaps

- No automated deployment or registry publishing workflow is included; the `containers` job only builds the images.
- Branch protection / required reviewers are GitHub repository settings, not files in the repo; enable "Require status checks" for the six CI jobs and block force-pushes on `main` after cloning/forking.
- Semgrep runs with `--severity ERROR`, so lower-severity findings are informational and do not block merges.
- Trivy runs with `ignore-unfixed: true`; fixed vulnerabilities at HIGH/CRITICAL fail the job.
