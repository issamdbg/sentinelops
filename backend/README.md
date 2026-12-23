# SentinelOps Backend

FastAPI backend for SentinelOps — assets, findings, scanner imports, log ingestion with
rule-based anomaly detection, RBAC, TOTP MFA, refresh-token rotation, rate limiting and a
hash-chained audit log.

See the repository root [`README.md`](../README.md) for the full architecture, API and
security documentation.

## Local development

```bash
cd backend
python -m venv .venv && source .venv/bin/activate    # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
cp ../.env.example ../.env

# SQLite works out of the box for local development:
export DATABASE_URL="sqlite+aiosqlite:///./sentinelops.db"
export REDIS_URL="memory://"
uvicorn app.main:app --reload
```

Interactive API docs: <http://127.0.0.1:8000/docs>

```bash
alembic upgrade head
python scripts/seed_demo.py --with-alerts
pytest --cov=app --cov-branch
ruff check .
```

## Layout

```text
app/
├── main.py            # app factory, middleware, exception handlers, lifespan
├── config.py          # pydantic-settings configuration
├── db.py              # async engine / session management
├── models.py          # SQLAlchemy 2.x models
├── schemas.py         # Pydantic v2 request/response schemas
├── security.py        # Argon2id, JWT, TOTP, backup codes, password policy
├── rate_limit.py      # Redis sliding-window rate limiter (in-memory fallback)
├── deps.py            # auth / RBAC / client-IP dependencies
├── routers/           # auth, users, assets, findings, imports, logs, alerts, audit, stats
└── services/
    ├── audit_chain.py       # hash-chained append-only audit log
    ├── mapping_owasp2025.py # CWE → OWASP Top 10:2025 lookup
    ├── findings.py          # CVSS severity, SLA, fingerprints, state machine
    ├── importers.py         # Trivy / ZAP / generic parsers
    ├── log_analysis.py      # pure detection rules R1–R4
    └── exporters.py         # CSV helpers
```
