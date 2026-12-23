# syntax=docker/dockerfile:1.7
# ---------- build stage: compile/collect wheels ----------
FROM python:3.15-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY pyproject.toml README.md ./
COPY app ./app
RUN pip wheel --wheel-dir /wheels .

# ---------- runtime stage: minimal, non-root ----------
FROM python:3.15-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 1000 sentinel \
    && useradd --uid 1000 --gid 1000 --create-home --shell /usr/sbin/nologin sentinel

WORKDIR /app
COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir /wheels/*.whl && rm -rf /wheels

COPY --chown=1000:1000 alembic.ini ./
COPY --chown=1000:1000 alembic ./alembic
COPY --chown=1000:1000 scripts ./scripts
COPY --chown=1000:1000 app ./app

USER 1000:1000
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"]

# Apply migrations, then serve. In production set ENVIRONMENT=production,
# a strong JWT_SECRET (>=32 random chars), and DATABASE_URL pointing at PostgreSQL.
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --proxy-headers --workers 2"]
