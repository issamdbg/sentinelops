"""Shared router helpers: pagination, Link headers, serializers and audit logging."""

from __future__ import annotations

import asyncio
import math
from datetime import UTC, datetime
from typing import Any

from fastapi import Request, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..models import Alert, Asset, AuditEvent, Finding, User
from ..schemas import AlertRead, AuditRead, FindingRead
from ..services.audit_chain import append_audit, ensure_utc
from ..services.findings import is_overdue
from ..services.mapping_owasp2025 import label_for


def utcnow() -> datetime:
    return datetime.now(UTC)


def page_count(total: int, page_size: int) -> int:
    return max(1, math.ceil(total / page_size)) if total else 0


def set_link_header(
    response: Response,
    request: Request,
    *,
    page: int,
    page_size: int,
    total: int,
    pages: int,
) -> None:
    links: list[str] = []
    if page > 1:
        links.append(f'<{request.url.include_query_params(page=page - 1, page_size=page_size)}>; rel="prev"')
    if page < pages:
        links.append(f'<{request.url.include_query_params(page=page + 1, page_size=page_size)}>; rel="next"')
    if pages:
        links.append(f'<{request.url.include_query_params(page=1, page_size=page_size)}>; rel="first"')
        links.append(f'<{request.url.include_query_params(page=pages, page_size=page_size)}>; rel="last"')
    if links:
        response.headers["Link"] = ", ".join(links)


async def write_audit(
    session: AsyncSession,
    request: Request,
    actor: User | None,
    *,
    action: str,
    entity_type: str,
    entity_id: str | None = None,
    diff: dict[str, Any] | None = None,
) -> AuditEvent:
    client = request.client.host if request.client else None
    lock: asyncio.Lock = request.app.state.audit_lock
    return await append_audit(
        session,
        lock,
        actor=actor,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        diff=diff or {},
        ip=client,
    )


async def finding_counts_for_assets(
    session: AsyncSession, asset_ids: list[str]
) -> dict[str, tuple[int, int]]:
    if not asset_ids:
        return {}
    rows = (
        await session.execute(
            select(Finding.asset_id, Finding.severity, Finding.state).where(
                Finding.asset_id.in_(asset_ids)
            )
        )
    ).all()
    counts: dict[str, list[int]] = {asset_id: [0, 0] for asset_id in asset_ids}
    for asset_id, severity, state in rows:
        if state in {"open", "triaged", "in_progress"}:
            counts.setdefault(asset_id, [0, 0])[0] += 1
            if severity == "critical":
                counts[asset_id][1] += 1
    return {key: (value[0], value[1]) for key, value in counts.items()}


def finding_to_read(finding: Finding, hostname: str | None = None) -> FindingRead:
    model = FindingRead.model_validate(finding)
    return model.model_copy(
        update={
            "asset_hostname": hostname,
            "owasp_label": label_for(finding.owasp_category),
            "is_overdue": is_overdue(finding),
        }
    )


def alert_to_read(alert: Alert, hostname: str | None = None) -> AlertRead:
    model = AlertRead.model_validate(alert)
    return model.model_copy(update={"asset_hostname": hostname})


def audit_to_read(event: AuditEvent) -> AuditRead:
    return AuditRead(
        id=event.id,
        actor_id=event.actor_id,
        actor_email=event.actor_email,
        action=event.action,
        entity_type=event.entity_type,
        entity_id=event.entity_id,
        diff=event.diff or {},
        ip=event.ip,
        prev_hash=bytes(event.prev_hash).hex(),
        entry_hash=bytes(event.entry_hash).hex(),
        created_at=ensure_utc(event.created_at),
    )


async def table_counts(session: AsyncSession) -> dict[str, int]:
    assets = (await session.execute(select(func.count()).select_from(Asset))).scalar_one()
    findings = (await session.execute(select(func.count()).select_from(Finding))).scalar_one()
    alerts = (await session.execute(select(func.count()).select_from(Alert))).scalar_one()
    return {"assets": assets, "findings": findings, "alerts": alerts}
