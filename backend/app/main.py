"""SentinelOps FastAPI application factory."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import __version__
from .config import Settings, get_settings
from .db import Database
from .rate_limit import RateLimiter
from .routers import alerts, assets, audit, auth, findings, imports, logs, stats, users, ws
from .ws import AlertBroadcaster

logger = logging.getLogger("sentinelops")

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved = settings or get_settings()
    database = Database(resolved.database_url)
    limiter = RateLimiter(resolved.redis_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if resolved.auto_create_tables:
            await database.create_all()
        try:
            yield
        finally:
            await limiter.close()
            await database.dispose()

    app = FastAPI(
        title="SentinelOps API",
        description=(
            "Defensive vulnerability and log analysis platform. Ingests your own scanner "
            "output and application logs; performs no scanning or offensive activity."
        ),
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
    )
    app.state.settings = resolved
    app.state.db = database
    app.state.limiter = limiter
    app.state.audit_lock = asyncio.Lock()
    app.state.broadcaster = AlertBroadcaster()

    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Asset-Key"],
        expose_headers=["Link", "Retry-After", "Content-Disposition"],
    )

    @app.middleware("http")
    async def security_and_size_middleware(request: Request, call_next):
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > resolved.max_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"request body exceeds {resolved.max_body_bytes} bytes"},
                    )
            except ValueError:
                pass
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if request.url.path.startswith(resolved.api_prefix):
            response.headers.setdefault(
                "Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"
            )
            response.headers.setdefault("Cache-Control", "no-store")
        if resolved.is_production:
            response.headers.setdefault(
                "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
            )
        return response

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("unhandled error on %s %s: %s", request.method, request.url.path, exc)
        return JSONResponse(status_code=500, content={"detail": "internal server error"})

    @app.get("/health", tags=["system"])
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "SentinelOps", "version": __version__}

    @app.get("/", include_in_schema=False)
    async def root() -> dict[str, str]:
        return {"name": "SentinelOps API", "docs": "/docs", "health": "/health"}

    api = resolved.api_prefix
    app.include_router(auth.router, prefix=api)
    app.include_router(users.router, prefix=api)
    app.include_router(assets.router, prefix=api)
    app.include_router(findings.router, prefix=api)
    app.include_router(imports.router, prefix=api)
    app.include_router(logs.router, prefix=api)
    app.include_router(alerts.router, prefix=api)
    app.include_router(audit.router, prefix=api)
    app.include_router(stats.router, prefix=api)
    app.include_router(ws.router, prefix=api)

    @app.get(f"{api}/health", tags=["system"])
    async def api_health() -> dict[str, str]:
        return {"status": "ok", "service": "SentinelOps", "version": __version__}

    return app


app = create_app()
