# Phase 7 — CI/CD: GitHub Actions with Security Gates

**Goal:** A pipeline where security failures block merges — visible, badge-bearing proof of DevSecOps competence.

## 7.1 Workflow: `.github/workflows/ci.yml` (on PR + main push)

Jobs (parallel where possible):
1. `backend-test`: Postgres 18 + Redis 8 services → ruff → pytest --cov → upload coverage artifact.
2. `frontend-test`: npm ci → lint → vitest → build → Playwright (chromium).
3. `sast`: semgrep (`p/owasp-top-ten`) — **hard gate**.
4. `sca`: trivy fs + pip-audit + npm audit — **hard gate**.
5. `secrets`: gitleaks — **hard gate**.
6. `summary`: coverage badge job artifact; commit status.

```yaml
name: ci
on:
  pull_request:
  push: { branches: [main] }
jobs:
  backend-test:
    runs-on: ubuntu-latest
    services:
      postgres: { image: postgres:18, env: { POSTGRES_PASSWORD: test }, ports: ['5432:5432'] }
      redis: { image: redis:8, ports: ['6379:6379'] }
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: '3.12' }
      - run: pip install -e ".[dev]"
      - run: ruff check .
      - run: pytest --cov=app --cov-branch
        env: { DATABASE_URL: 'postgresql+psycopg://postgres:test@localhost:5432/postgres', REDIS_URL: 'redis://localhost:6379/0', JWT_SECRET: 'ci-only-secret' }
  sast:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: |
          pip install semgrep
          semgrep ci --config p/owasp-top-ten
```

## 7.2 Workflow: `.github/workflows/security-weekly.yml`

- Schedule: `cron: '0 6 * * 1'` — full Trivy + pip-audit + npm audit against `main`, opens an issue titled "Weekly security scan — findings" if non-empty. (Shows continuous monitoring, not one-shot.)

## 7.3 Workflow: `.github/workflows/deploy.yml` (after Phase 8)

- On tag `v*` → build/push images to GHCR (Trivy image scan before push) → deploy to hosting → smoke test `/health`.
- **Secrets** only via GitHub Secrets (`gitleaks` gate above protects against leaks).

## 7.4 Repo Hygiene Automation

- Dependabot: pip, npm, docker, actions ecosystems, weekly.
- Branch protection on `main`: required CI checks = all 5 jobs; 1 review (self-approve disabled — ask a friend or set rules you document honestly).
- PR template with a security checklist ("Does this PR add an endpoint? → RBAC + audit event + tests?").

## Acceptance Criteria

- [ ] PR with failing test → CI red, merge blocked (screenshot for LinkedIn).
- [ ] PR with Semgrep ERROR finding → sast job fails.
- [ ] All checks green on a clean PR; README badges show build + coverage.
- [ ] Dependabot PR visible within a week.
- [ ] Weekly scan workflow appears under repo "Scheduled" runs.

## Test Commands (local dry-run of the pipeline)

```bash
act -j backend-test        # optional: nektos/act to run workflows locally
gh run watch               # watch live CI runs from CLI
```
