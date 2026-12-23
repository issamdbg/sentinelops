"""Audit trail queries and hash-chain verification (admin only)."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..deps import global_rate_limit, require_role
from ..models import AuditEvent, User
from ..schemas import AuditRead, AuditVerifyResponse, Page
from ..services.audit_chain import verify_chain
from ..services.exporters import iter_csv
from .common import audit_to_read, page_count, set_link_header

router = APIRouter(prefix="/audit", tags=["audit"], dependencies=[Depends(global_rate_limit)])


def _audit_query(*, entity_type: str | None, entity_id: str | None, action: str | None, search: str | None):
    query = select(AuditEvent)
    if entity_type:
        query = query.where(AuditEvent.entity_type == entity_type)
    if entity_id:
        query = query.where(AuditEvent.entity_id == entity_id)
    if action:
        query = query.where(AuditEvent.action == action)
    if search:
        pattern = f"%{search.strip().lower()}%"
        query = query.where(
            or_(
                func.lower(func.coalesce(AuditEvent.actor_email, "")).like(pattern),
                func.lower(AuditEvent.action).like(pattern),
                func.lower(func.coalesce(AuditEvent.entity_id, "")).like(pattern),
            )
        )
    return query


@router.get("", response_model=Page[AuditRead])
async def list_audit_events(
    request: Request,
    response: Response,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    entity_type: str | None = Query(default=None, max_length=32),
    entity_id: str | None = Query(default=None, max_length=64),
    action: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=120),
    _: User = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> Page[AuditRead]:
    query = _audit_query(entity_type=entity_type, entity_id=entity_id, action=action, search=search)
    total = (await session.execute(select(func.count()).select_from(query.subquery()))).scalar_one()
    pages = page_count(total, page_size)
    rows = (
        await session.execute(
            query.order_by(AuditEvent.id.desc()).offset((page - 1) * page_size).limit(page_size)
        )
    ).scalars().all()
    set_link_header(response, request, page=page, page_size=page_size, total=total, pages=pages)
    return Page(
        items=[audit_to_read(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.get("/verify", response_model=AuditVerifyResponse)
async def verify_audit_chain(
    _: User = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> AuditVerifyResponse:
    result = await verify_chain(session)
    return AuditVerifyResponse(**result)


@router.get("/export.csv")
@router.get("/export")
async def export_audit_csv(
    entity_type: str | None = Query(default=None, max_length=32),
    entity_id: str | None = Query(default=None, max_length=64),
    action: str | None = Query(default=None, max_length=64),
    search: str | None = Query(default=None, max_length=120),
    _: User = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> StreamingResponse:
    query = _audit_query(entity_type=entity_type, entity_id=entity_id, action=action, search=search)
    rows = (await session.execute(query.order_by(AuditEvent.id.desc()).limit(10000))).scalars().all()
    columns = [
        "id", "created_at", "actor_email", "action", "entity_type", "entity_id", "ip",
        "prev_hash", "entry_hash", "diff",
    ]
    records = [
        {
            "id": row.id,
            "created_at": row.created_at.isoformat(),
            "actor_email": row.actor_email or "",
            "action": row.action,
            "entity_type": row.entity_type,
            "entity_id": row.entity_id or "",
            "ip": row.ip or "",
            "prev_hash": bytes(row.prev_hash).hex(),
            "entry_hash": bytes(row.entry_hash).hex(),
            "diff": json.dumps(row.diff or {}, separators=(",", ":"), sort_keys=True),
        }
        for row in rows
    ]
    return StreamingResponse(
        iter_csv(records, columns),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="sentinelops-audit.csv"'},
    )
