"""Shared FastAPI dependencies: client IP, rate limiting, authentication and RBAC."""

from __future__ import annotations

import asyncio
from collections.abc import Callable

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from .config import Settings
from .db import get_session
from .models import User
from .rate_limit import RateLimiter
from .security import decode_token

bearer_scheme = HTTPBearer(auto_error=False, description="JWT access token")


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_limiter(request: Request) -> RateLimiter:
    return request.app.state.limiter


def get_audit_lock(request: Request) -> asyncio.Lock:
    return request.app.state.audit_lock


def client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


async def global_rate_limit(
    request: Request,
    limiter: RateLimiter = Depends(get_limiter),
    settings: Settings = Depends(get_app_settings),
) -> None:
    """Per-IP sliding window applied to every API route (default 100 req/min)."""
    decision = await limiter.hit(
        f"rl:global:{client_ip(request)}", settings.rate_limit_per_min, 60
    )
    if not decision.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="rate limit exceeded",
            headers={"Retry-After": str(decision.retry_after)},
        )


def _unauthorized(detail: str = "not authenticated") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    session: AsyncSession = Depends(get_session),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise _unauthorized()
    settings: Settings = request.app.state.settings
    try:
        payload = decode_token(credentials.credentials, settings.jwt_secret, expected_type="access")
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="access token expired",
            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'},
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise _unauthorized("invalid access token") from exc

    user = await session.get(User, payload.get("sub"))
    if user is None or not user.is_active:
        raise _unauthorized("account is disabled or no longer exists")
    return user


def require_role(*roles: str) -> Callable[..., User]:
    """FastAPI dependency factory: ``Depends(require_role("admin", "analyst"))``."""
    allowed = {str(role).lower() for role in roles}

    async def dependency(user: User = Depends(get_current_user)) -> User:
        if (user.role or "").lower() not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="insufficient role for this action",
            )
        return user

    return dependency
