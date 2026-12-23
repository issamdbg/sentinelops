"""Detection alerts: list, acknowledge and CSV export."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..deps import global_rate_limit, require_role
from ..models import Alert, Asset, User, utcnow
from ..schemas import AlertAckResponse, AlertRead, Page
from ..services.exporters import iter_csv
from .common import alert_to_read, page_count, set_link_header, write_audit

router = APIRouter(prefix="/alerts", tags=["alerts"], dependencies=[Depends(global_rate_limit)])


def _filters(
    *,
    acknowledged: bool | None,
    severity: str | None,
    asset_id: str | None,
    rule_id: str | None,
    hours: int | None,
):
    query = (
        select(Alert, Asset.hostname)
        .join(Asset, Asset.id == Alert.asset_id)
        .where(Asset.is_deleted.is_(False))
    )
    count_query = (
        select(func.count())
        .select_from(Alert)
        .join(Asset, Asset.id == Alert.asset_id)
        .where(Asset.is_deleted.is_(False))
    )
    conditions: list[Any] = []
    if acknowledged is not None:
        conditions.append(Alert.is_acknowledged.is_(acknowledged))
    if severity:
        conditions.append(Alert.severity == severity.lower())
    if asset_id:
        conditions.append(Alert.asset_id == asset_id)
    if rule_id:
        conditions.append(Alert.rule_id == rule_id.upper())
    if hours:
        conditions.append(Alert.created_at >= datetime.now(UTC) - timedelta(hours=hours))
    query = query.where(*conditions)
    count_query = count_query.where(*conditions)
    return query, count_query


@router.get("", response_model=Page[AlertRead])
async def list_alerts(
    request: Request,
    response: Response,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    acknowledged: bool | None = Query(default=None),
    severity: str | None = Query(default=None),
    asset_id: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    hours: int | None = Query(default=None, ge=1, le=24 * 90),
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> Page[AlertRead]:
    query, count_query = _filters(
        acknowledged=acknowledged, severity=severity, asset_id=asset_id, rule_id=rule_id, hours=hours
    )
    total = (await session.execute(count_query)).scalar_one()
    pages = page_count(total, page_size)
    rows = (
        await session.execute(
            query.order_by(Alert.created_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
    ).all()
    set_link_header(response, request, page=page, page_size=page_size, total=total, pages=pages)
    return Page(
        items=[alert_to_read(alert, hostname) for alert, hostname in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/export.csv")
@router.get("/export")
async def export_alerts_csv(
    acknowledged: bool | None = Query(default=None),
    severity: str | None = Query(default=None),
    asset_id: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    hours: int | None = Query(default=None, ge=1, le=24 * 90),
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> StreamingResponse:
    query, _count = _filters(
        acknowledged=acknowledged, severity=severity, asset_id=asset_id, rule_id=rule_id, hours=hours
    )
    rows = (await session.execute(query.order_by(Alert.created_at.desc()).limit(10000))).all()
    columns = [
        "id", "rule_id", "severity", "title", "asset", "count", "is_acknowledged",
        "first_seen_at", "last_seen_at", "details",
    ]
    records = [
        {
            "id": alert.id,
            "rule_id": alert.rule_id,
            "severity": alert.severity,
            "title": alert.title,
            "asset": hostname,
            "count": alert.count,
            "is_acknowledged": alert.is_acknowledged,
            "first_seen_at": alert.first_seen_at.isoformat(),
            "last_seen_at": alert.last_seen_at.isoformat(),
            "details": json.dumps(alert.details or {}, separators=(",", ":"), sort_keys=True),
        }
        for alert, hostname in rows
    ]
    return StreamingResponse(
        iter_csv(records, columns),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="sentinelops-alerts.csv"'},
    )


@router.post("/{alert_id}/acknowledge", response_model=AlertAckResponse)
async def acknowledge_alert(
    alert_id: str,
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> AlertAckResponse:
    alert = await session.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="alert not found")
    if not alert.is_acknowledged:
        alert.is_acknowledged = True
        alert.acknowledged_by = actor.id
        alert.acknowledged_at = utcnow()
        await write_audit(
            session, request, actor, action="alert.acknowledge", entity_type="alert",
            entity_id=alert.id, diff={"rule_id": alert.rule_id, "asset_id": alert.asset_id},
        )
        await session.commit()
        await session.refresh(alert)
    return AlertAckResponse(
        id=alert.id, is_acknowledged=alert.is_acknowledged, acknowledged_at=alert.acknowledged_at
    )
