"""Log ingestion (per-asset API key) with rule-based anomaly detection and alert dedup."""

from __future__ import annotations

from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import Settings
from ..db import get_session
from ..deps import client_ip, get_app_settings, get_limiter, global_rate_limit, require_role
from ..models import Alert, Asset, LogEvent, User, utcnow
from ..rate_limit import RateLimiter
from ..schemas import LogBatchIn, LogBatchResponse, LogEventRead, Page
from ..security import hash_api_key
from ..services.audit_chain import ensure_utc
from ..services.log_analysis import Event, analyze_batch
from .common import alert_to_read, page_count, set_link_header, write_audit

router = APIRouter(prefix="/logs", tags=["logs"], dependencies=[Depends(global_rate_limit)])


def _parse_timestamp(value: datetime | str) -> datetime:
    if isinstance(value, datetime):
        return ensure_utc(value)
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=f"invalid event timestamp: {value!r}") from exc
    return ensure_utc(parsed)


@router.post("/batch", response_model=LogBatchResponse)
async def ingest_log_batch(
    payload: LogBatchIn,
    request: Request,
    x_asset_key: str | None = Header(default=None, alias="X-Asset-Key"),
    session: AsyncSession = Depends(get_session),
    limiter: RateLimiter = Depends(get_limiter),
    settings: Settings = Depends(get_app_settings),
) -> LogBatchResponse:
    prefix = (x_asset_key or "")[:12]
    asset: Asset | None = None
    if x_asset_key:
        key_hash = hash_api_key(x_asset_key.strip())
        asset = (
            await session.execute(
                select(Asset).where(
                    Asset.api_key_hash == key_hash, Asset.is_deleted.is_(False)
                )
            )
        ).scalar_one_or_none()
    if asset is None:
        await write_audit(
            session,
            request,
            None,
            action="logs.ingest_denied",
            entity_type="asset",
            entity_id=None,
            diff={
                "reason": "invalid or missing asset key",
                "key_prefix": prefix,
                "ip": client_ip(request),
            },
        )
        await session.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="invalid or missing asset API key",
        )

    decision = await limiter.hit(
        f"rl:asset:{asset.id}", settings.asset_key_rate_limit_per_min, 60
    )
    if not decision.allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="asset ingestion rate limit exceeded",
            headers={"Retry-After": str(max(1, decision.retry_after))},
        )

    now = utcnow()
    asset.api_key_last_used_at = now
    analysis_events: list[Event] = []
    for item in payload.events:
        timestamp = _parse_timestamp(item.timestamp)
        session.add(
            LogEvent(
                asset_id=asset.id,
                timestamp=timestamp,
                level=item.level.lower()[:16],
                message=item.message,
                user=item.user,
                source_ip=item.source_ip,
                country=item.country.upper()[:8] if item.country else None,
                event_type=item.event_type.lower()[:48],
                created_at=now,
            )
        )
        analysis_events.append(
            Event(
                timestamp=timestamp,
                event_type=item.event_type,
                level=item.level,
                message=item.message,
                user=item.user,
                source_ip=item.source_ip,
                country=item.country.upper() if item.country else None,
            )
        )
    await session.flush()

    # 7-day hourly baseline from persisted events (same asset, before this batch).
    week_ago = now - timedelta(days=7)
    prior_count = (
        await session.execute(
            select(func.count())
            .select_from(LogEvent)
            .where(LogEvent.asset_id == asset.id, LogEvent.timestamp >= week_ago)
        )
    ).scalar_one()
    baseline_hourly = float(prior_count) / 168.0
    detections = analyze_batch(analysis_events, baseline_hourly=baseline_hourly)

    dedup_cutoff = now - timedelta(minutes=settings.alert_dedup_minutes)
    alerts_created = 0
    alerts_updated = 0
    touched_alerts: list[Alert] = []
    for detection in detections:
        candidates = (
            await session.execute(
                select(Alert)
                .where(
                    Alert.asset_id == asset.id,
                    Alert.rule_id == detection.rule_id,
                    Alert.source_key == detection.source_key,
                )
                .order_by(Alert.created_at.desc())
                .limit(20)
            )
        ).scalars().all()
        recent = next(
            (row for row in candidates if ensure_utc(row.last_seen_at) >= dedup_cutoff), None
        )
        if recent is not None:
            recent.count += 1
            recent.last_seen_at = now
            recent.details = detection.details
            recent.is_acknowledged = False
            recent.acknowledged_by = None
            recent.acknowledged_at = None
            alerts_updated += 1
            touched_alerts.append(recent)
        else:
            alert = Alert(
                asset_id=asset.id,
                rule_id=detection.rule_id,
                severity=detection.severity,
                title=detection.title,
                details=detection.details,
                source_key=detection.source_key,
                count=1,
                is_acknowledged=False,
                first_seen_at=now,
                last_seen_at=now,
                created_at=now,
            )
            session.add(alert)
            await session.flush()
            alerts_created += 1
            touched_alerts.append(alert)

    await write_audit(
        session,
        request,
        None,
        action="logs.ingest",
        entity_type="asset",
        entity_id=asset.id,
        diff={
            "accepted": len(payload.events),
            "alerts_created": alerts_created,
            "alerts_updated": alerts_updated,
            "key_prefix": asset.api_key_prefix,
        },
    )
    await session.commit()
    for alert in touched_alerts:
        await session.refresh(alert)

    serialized = [alert_to_read(alert, asset.hostname) for alert in touched_alerts]
    broadcaster = request.app.state.broadcaster
    for model in serialized:
        await broadcaster.broadcast({"type": "alert", "alert": model.model_dump(mode="json")})

    return LogBatchResponse(
        accepted=len(payload.events),
        alerts_created=alerts_created,
        alerts_updated=alerts_updated,
        alerts=[model.model_dump(mode="json") for model in serialized],
    )


@router.get("", response_model=Page[LogEventRead])
async def list_logs(
    request: Request,
    response: Response,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    asset_id: str | None = Query(default=None),
    level: str | None = Query(default=None),
    event_type: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> Page[LogEventRead]:
    query = select(LogEvent)
    if asset_id:
        query = query.where(LogEvent.asset_id == asset_id)
    if level:
        query = query.where(LogEvent.level == level.lower())
    if event_type:
        query = query.where(LogEvent.event_type == event_type.lower())
    if search:
        query = query.where(func.lower(LogEvent.message).like(f"%{search.strip().lower()}%"))
    total = (await session.execute(select(func.count()).select_from(query.subquery()))).scalar_one()
    pages = page_count(total, page_size)
    rows = (
        await session.execute(
            query.order_by(LogEvent.timestamp.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).scalars().all()
    set_link_header(response, request, page=page, page_size=page_size, total=total, pages=pages)
    return Page(
        items=[LogEventRead.model_validate(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )
