"""Authentication: login, MFA, refresh-token rotation/reuse detection, sessions."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import Settings
from ..db import get_session
from ..deps import (
    client_ip,
    get_app_settings,
    get_current_user,
    get_limiter,
)
from ..models import RefreshToken, User, utcnow
from ..rate_limit import RateLimiter
from ..schemas import (
    BootstrapRequest,
    LoginRequest,
    LogoutRequest,
    MfaConfirmResponse,
    MfaDisableRequest,
    MfaEnableRequest,
    MfaEnrollResponse,
    MfaRequiredResponse,
    MfaVerifyRequest,
    RefreshRequest,
    SessionRead,
    TokenResponse,
    UserRead,
)
from ..security import (
    consume_backup_code,
    create_access_token,
    create_mfa_token,
    decode_token,
    generate_backup_codes,
    generate_refresh_token,
    generate_totp_secret,
    hash_backup_codes,
    hash_password,
    hash_refresh_token,
    totp_provisioning_uri,
    verify_password,
    verify_totp,
)
from ..services.audit_chain import ensure_utc
from .common import write_audit

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_REUSE_MESSAGE = "refresh token reuse detected; all sessions revoked"


def _account_key(email: str) -> str:
    return hashlib.sha256(email.lower().encode("utf-8")).hexdigest()[:24]


def _retry_header(wait: int) -> dict[str, str]:
    return {"Retry-After": str(max(1, int(wait)))}


async def _enforce_limit(
    limiter: RateLimiter, key: str, limit: int, window: int, detail: str
) -> None:
    decision = await limiter.hit(key, limit, window)
    if not decision.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=detail,
            headers=_retry_header(decision.retry_after),
        )


async def _issue_session(
    session: AsyncSession,
    *,
    user: User,
    request: Request,
    settings: Settings,
) -> tuple[str, str]:
    access, _jti = create_access_token(
        user.id, user.role, settings.jwt_secret, settings.jwt_access_ttl_min
    )
    raw_refresh, refresh_hash = generate_refresh_token()
    session.add(
        RefreshToken(
            user_id=user.id,
            token_hash=refresh_hash,
            ip=client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:255] or None,
            expires_at=utcnow() + timedelta(days=settings.jwt_refresh_ttl_days),
        )
    )
    await session.flush()
    return access, raw_refresh


def _token_response(user: User, access: str, refresh: str, settings: Settings) -> TokenResponse:
    return TokenResponse(
        access_token=access,
        refresh_token=refresh,
        expires_in=settings.jwt_access_ttl_min * 60,
        user=UserRead.model_validate(user),
    )


async def _revoke_all(session: AsyncSession, user_id: str) -> int:
    tokens = (
        await session.execute(
            select(RefreshToken).where(
                RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None)
            )
        )
    ).scalars().all()
    now = utcnow()
    for token in tokens:
        token.revoked_at = now
    return len(tokens)


async def _authenticate_password(
    session: AsyncSession,
    limiter: RateLimiter,
    request: Request,
    settings: Settings,
    *,
    email: str,
    password: str,
) -> tuple[User, TokenResponse | MfaRequiredResponse]:
    email = email.strip().lower()
    ip = client_ip(request)
    # Sliding windows: 5 attempts/min/IP and 15/hour/account. The hit is recorded before
    # verification so failed attempts count towards both limits.
    for key, limit, window, detail in (
        (
            f"rl:login:ip:{ip}",
            settings.login_rate_limit_per_min,
            60,
            "too many login attempts; try again later",
        ),
        (
            f"rl:login:acct:{_account_key(email)}",
            settings.login_rate_limit_per_hour,
            3600,
            "too many login attempts for this account; try again later",
        ),
    ):
        decision = await limiter.hit(key, limit, window)
        if not decision.allowed:
            await write_audit(
                session,
                request,
                None,
                action="auth.login_rate_limited",
                entity_type="user",
                entity_id=None,
                diff={"email": email, "ip": ip, "window": window},
            )
            await session.commit()
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=detail,
                headers=_retry_header(decision.retry_after),
            )

    user = (
        await session.execute(select(User).where(User.email == email))
    ).scalar_one_or_none()
    password_ok = verify_password(password, user.password_hash if user else None)
    if not user or not password_ok or not user.is_active:
        await write_audit(
            session,
            request,
            None,
            action="auth.login_failed",
            entity_type="user",
            entity_id=user.id if user else None,
            diff={"email": email, "ip": ip, "reason": "invalid credentials"},
        )
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if user.totp_enabled:
        mfa_token = create_mfa_token(user.id, settings.jwt_secret, settings.mfa_token_ttl_sec)
        return user, MfaRequiredResponse(mfa_token=mfa_token)

    access, refresh = await _issue_session(session, user=user, request=request, settings=settings)
    await write_audit(
        session, request, user, action="auth.login", entity_type="user", entity_id=user.id,
        diff={"ip": ip, "mfa": False},
    )
    await session.commit()
    return user, _token_response(user, access, refresh, settings)


@router.post("/bootstrap", response_model=UserRead, status_code=status.HTTP_201_CREATED)
async def bootstrap_first_admin(
    payload: BootstrapRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
) -> UserRead:
    """Create the first administrator. Disabled permanently once any account exists."""
    from sqlalchemy import func

    existing = (await session.execute(select(func.count()).select_from(User))).scalar_one()
    if existing:
        raise HTTPException(
            status_code=403, detail="bootstrap is only available before the first account exists"
        )
    user = User(
        email=str(payload.email).lower(),
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        role="admin",
        is_active=True,
    )
    session.add(user)
    await session.flush()
    await write_audit(
        session, request, user, action="auth.bootstrap", entity_type="user", entity_id=user.id,
        diff={"email": user.email, "role": "admin"},
    )
    await session.commit()
    await session.refresh(user)
    return UserRead.model_validate(user)


@router.post("/login", response_model=None)
async def login(
    payload: LoginRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
    limiter: RateLimiter = Depends(get_limiter),
    settings: Settings = Depends(get_app_settings),
) -> TokenResponse | MfaRequiredResponse:
    _user, result = await _authenticate_password(
        session, limiter, request, settings, email=str(payload.email), password=payload.password
    )
    return result


@router.post("/token", response_model=TokenResponse, include_in_schema=False)
async def token_form(
    request: Request,
    form: OAuth2PasswordRequestForm = Depends(),
    session: AsyncSession = Depends(get_session),
    limiter: RateLimiter = Depends(get_limiter),
    settings: Settings = Depends(get_app_settings),
) -> TokenResponse:
    """OAuth2 password-flow compatibility endpoint (non-MFA accounts only)."""
    _user, result = await _authenticate_password(
        session, limiter, request, settings, email=form.username, password=form.password
    )
    if isinstance(result, MfaRequiredResponse):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="MFA required; use POST /api/v1/auth/login",
        )
    return result


@router.post("/mfa/verify", response_model=TokenResponse)
async def verify_mfa(
    payload: MfaVerifyRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
    limiter: RateLimiter = Depends(get_limiter),
    settings: Settings = Depends(get_app_settings),
) -> TokenResponse:
    await _enforce_limit(
        limiter, f"rl:mfa:ip:{client_ip(request)}", 10, 60, "too many MFA attempts; try again later"
    )
    try:
        claims = decode_token(payload.mfa_token, settings.jwt_secret, expected_type="mfa")
    except jwt.InvalidTokenError as exc:
        raise HTTPException(status_code=401, detail="invalid or expired MFA challenge") from exc
    user = await session.get(User, claims.get("sub"))
    if not user or not user.is_active or not user.totp_enabled:
        raise HTTPException(status_code=401, detail="invalid or expired MFA challenge")

    code = payload.code.strip()
    used_backup = False
    valid = verify_totp(user.totp_secret, code)
    if not valid:
        matched, remaining = consume_backup_code(code, list(user.backup_code_hashes or []))
        if matched:
            valid = True
            used_backup = True
            user.backup_code_hashes = remaining
    if not valid:
        await write_audit(
            session, request, None, action="auth.mfa_failed", entity_type="user", entity_id=user.id,
            diff={"ip": client_ip(request)},
        )
        await session.commit()
        raise HTTPException(status_code=401, detail="invalid MFA code")

    access, refresh = await _issue_session(session, user=user, request=request, settings=settings)
    await write_audit(
        session, request, user, action="auth.login", entity_type="user", entity_id=user.id,
        diff={"ip": client_ip(request), "mfa": True, "backup_code": used_backup},
    )
    await session.commit()
    return _token_response(user, access, refresh, settings)


@router.post("/refresh", response_model=TokenResponse)
async def refresh_tokens(
    payload: RefreshRequest,
    request: Request,
    session: AsyncSession = Depends(get_session),
    limiter: RateLimiter = Depends(get_limiter),
    settings: Settings = Depends(get_app_settings),
) -> TokenResponse:
    await _enforce_limit(
        limiter, f"rl:refresh:ip:{client_ip(request)}", 60, 60, "too many refresh requests"
    )
    token_hash = hash_refresh_token(payload.refresh_token)
    stored = (
        await session.execute(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    ).scalar_one_or_none()
    if not stored:
        raise HTTPException(status_code=401, detail="invalid refresh token")

    if stored.revoked_at is not None:
        revoked = await _revoke_all(session, stored.user_id)
        user = await session.get(User, stored.user_id)
        await write_audit(
            session, request, user, action="auth.refresh_reuse_detected", entity_type="session",
            entity_id=stored.id, diff={"sessions_revoked": revoked, "token_id": stored.id},
        )
        await session.commit()
        raise HTTPException(status_code=401, detail=REFRESH_REUSE_MESSAGE)

    if ensure_utc(stored.expires_at) <= datetime.now(UTC):
        stored.revoked_at = utcnow()
        await session.commit()
        raise HTTPException(status_code=401, detail="refresh token expired")

    user = await session.get(User, stored.user_id)
    if not user or not user.is_active:
        stored.revoked_at = utcnow()
        await session.commit()
        raise HTTPException(status_code=401, detail="account is disabled or no longer exists")

    access, raw_refresh = await _issue_session(session, user=user, request=request, settings=settings)
    new_row = (
        await session.execute(
            select(RefreshToken).where(RefreshToken.token_hash == hash_refresh_token(raw_refresh))
        )
    ).scalar_one()
    stored.revoked_at = utcnow()
    stored.replaced_by = new_row.id
    await write_audit(
        session, request, user, action="auth.refresh", entity_type="session", entity_id=new_row.id,
        diff={"replaced_token_id": stored.id},
    )
    await session.commit()
    return _token_response(user, access, raw_refresh, settings)


@router.post("/logout")
async def logout(
    payload: LogoutRequest,
    request: Request,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    revoked = 0
    now = utcnow()
    if payload.all_sessions:
        revoked = await _revoke_all(session, user.id)
        action = "auth.logout_all"
    else:
        action = "auth.logout"
        if payload.refresh_token:
            token_hash = hash_refresh_token(payload.refresh_token)
            stored = (
                await session.execute(
                    select(RefreshToken).where(
                        RefreshToken.token_hash == token_hash, RefreshToken.user_id == user.id
                    )
                )
            ).scalar_one_or_none()
            if stored and stored.revoked_at is None:
                stored.revoked_at = now
                revoked = 1
        if revoked == 0:
            # Without a refresh token, end the user's active sessions as a safe default.
            revoked = await _revoke_all(session, user.id)
    await write_audit(
        session, request, user, action=action, entity_type="session", entity_id=user.id,
        diff={"sessions_revoked": revoked},
    )
    await session.commit()
    return {"status": "ok", "sessions_revoked": revoked}


@router.post("/logout-all")
async def logout_all(
    request: Request,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    revoked = await _revoke_all(session, user.id)
    await write_audit(
        session, request, user, action="auth.logout_all", entity_type="session", entity_id=user.id,
        diff={"sessions_revoked": revoked},
    )
    await session.commit()
    return {"status": "ok", "sessions_revoked": revoked}


@router.get("/sessions", response_model=list[SessionRead])
async def list_sessions(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> list[SessionRead]:
    rows = (
        await session.execute(
            select(RefreshToken)
            .where(RefreshToken.user_id == user.id)
            .order_by(RefreshToken.created_at.desc())
            .limit(50)
        )
    ).scalars().all()
    now = datetime.now(UTC)
    active = [row for row in rows if row.revoked_at is None and ensure_utc(row.expires_at) > now]
    newest = active[0].id if active else None
    return [
        SessionRead(
            id=row.id,
            ip=row.ip,
            user_agent=row.user_agent,
            created_at=ensure_utc(row.created_at),
            expires_at=ensure_utc(row.expires_at),
            current=row.id == newest,
        )
        for row in active
    ]


@router.get("/me", response_model=UserRead)
async def me(user: User = Depends(get_current_user)) -> UserRead:
    return UserRead.model_validate(user)


@router.post("/mfa/enroll", response_model=MfaEnrollResponse)
async def enroll_mfa(
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> MfaEnrollResponse:
    secret = generate_totp_secret()
    user.totp_pending_secret = secret
    await session.commit()
    return MfaEnrollResponse(
        secret=secret,
        provisioning_uri=totp_provisioning_uri(secret, user.email),
    )


@router.post("/mfa/confirm", response_model=MfaConfirmResponse)
async def confirm_mfa(
    payload: MfaEnableRequest,
    request: Request,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> MfaConfirmResponse:
    if not user.totp_pending_secret:
        raise HTTPException(status_code=422, detail="start MFA enrollment first")
    if not verify_totp(user.totp_pending_secret, payload.code):
        raise HTTPException(status_code=400, detail="invalid TOTP code")
    codes = generate_backup_codes(10)
    user.totp_secret = user.totp_pending_secret
    user.totp_pending_secret = None
    user.totp_enabled = True
    user.backup_code_hashes = hash_backup_codes(codes)
    await write_audit(
        session, request, user, action="auth.mfa_enabled", entity_type="user", entity_id=user.id,
        diff={"backup_codes_issued": len(codes)},
    )
    await session.commit()
    return MfaConfirmResponse(backup_codes=codes)


@router.post("/mfa/disable")
async def disable_mfa(
    payload: MfaDisableRequest,
    request: Request,
    user: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="invalid password")
    was_enabled = user.totp_enabled
    user.totp_enabled = False
    user.totp_secret = None
    user.totp_pending_secret = None
    user.backup_code_hashes = []
    await write_audit(
        session, request, user, action="auth.mfa_disabled", entity_type="user", entity_id=user.id,
        diff={"was_enabled": was_enabled},
    )
    await session.commit()
    return {"status": "ok", "totp_enabled": False}
