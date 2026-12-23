"""Vulnerability findings: CRUD, filtering, state transitions and CSV export."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..deps import global_rate_limit, require_role
from ..models import Asset, Finding, User, utcnow
from ..schemas import (
    FindingCreate,
    FindingRead,
    FindingStateUpdate,
    Page,
)
from ..services.exporters import iter_csv
from ..services.findings import (
    ACTIVE_STATES,
    InvalidTransitionError,
    compute_fingerprint,
    compute_sla_due,
    resolve_severity,
    validate_transition,
)
from ..services.mapping_owasp2025 import classify
from .common import finding_to_read, page_count, set_link_header, write_audit

router = APIRouter(prefix="/findings", tags=["findings"], dependencies=[Depends(global_rate_limit)])

EXPORT_COLUMNS = [
    "id",
    "title",
    "severity",
    "state",
    "asset",
    "cve_id",
    "cvss_score",
    "owasp_category",
    "sla_due_at",
    "first_seen",
    "last_seen",
    "path",
]


def _filtered_query(
    *,
    severity: str | None,
    state: str | None,
    asset_id: str | None,
    owasp: str | None,
    search: str | None,
    overdue: bool | None,
):
    query = select(Finding, Asset.hostname).join(Asset, Asset.id == Finding.asset_id).where(
        Asset.is_deleted.is_(False)
    )
    count_query = (
        select(func.count())
        .select_from(Finding)
        .join(Asset, Asset.id == Finding.asset_id)
        .where(Asset.is_deleted.is_(False))
    )
    conditions: list[Any] = []
    if severity:
        conditions.append(Finding.severity == severity.lower())
    if state:
        conditions.append(Finding.state == state.lower())
    if asset_id:
        conditions.append(Finding.asset_id == asset_id)
    if owasp:
        conditions.append(Finding.owasp_category == owasp.upper()[:3])
    if search:
        pattern = f"%{search.strip().lower()}%"
        conditions.append(
            or_(
                func.lower(Finding.title).like(pattern),
                func.lower(func.coalesce(Finding.cve_id, "")).like(pattern),
                func.lower(func.coalesce(Finding.path, "")).like(pattern),
            )
        )
    if overdue is True:
        now = datetime.now(UTC)
        conditions.append(Finding.sla_due_at.is_not(None))
        conditions.append(Finding.sla_due_at < now)
        conditions.append(Finding.state.in_(ACTIVE_STATES))
    elif overdue is False:
        conditions.append(
            or_(
                Finding.sla_due_at.is_(None),
                Finding.sla_due_at >= datetime.now(UTC),
                Finding.state.in_(("mitigated", "accepted_risk")),
            )
        )
    query = query.where(*conditions)
    count_query = count_query.where(*conditions)
    return query, count_query


@router.get("", response_model=Page[FindingRead])
async def list_findings(
    request: Request,
    response: Response,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    severity: str | None = Query(default=None),
    state: str | None = Query(default=None),
    asset_id: str | None = Query(default=None),
    owasp: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    overdue: bool | None = Query(default=None),
    sort: str = Query(default="risk", pattern="^(risk|newest|oldest|sla|cvss)$"),
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> Page[FindingRead]:
    query, count_query = _filtered_query(
        severity=severity, state=state, asset_id=asset_id, owasp=owasp, search=search, overdue=overdue
    )
    total = (await session.execute(count_query)).scalar_one()
    pages = page_count(total, page_size)
    order = {
        "newest": (Finding.first_seen.desc(),),
        "oldest": (Finding.first_seen.asc(),),
        "sla": (Finding.sla_due_at.asc().nulls_last(), Finding.first_seen.desc()),
        "cvss": (Finding.cvss_score.desc().nulls_last(), Finding.first_seen.desc()),
        "risk": (
            func.coalesce(Finding.cvss_score, 0).desc(),
            Finding.first_seen.desc(),
        ),
    }[sort]
    rows = (
        await session.execute(
            query.order_by(*order).offset((page - 1) * page_size).limit(page_size)
        )
    ).all()
    set_link_header(response, request, page=page, page_size=page_size, total=total, pages=pages)
    return Page(
        items=[finding_to_read(finding, hostname) for finding, hostname in rows],
        total=total,
        page=page,
        page_size=page_size,
        pages=pages,
    )


@router.post("", response_model=FindingRead, status_code=status.HTTP_201_CREATED)
async def create_finding(
    payload: FindingCreate,
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> FindingRead:
    asset = await session.get(Asset, payload.asset_id)
    if not asset or asset.is_deleted:
        raise HTTPException(status_code=422, detail="asset_id does not match an active asset")
    severity = resolve_severity(
        cvss_score=payload.cvss_score,
        hint=payload.severity.value if payload.severity else None,
        fallback="medium",
    )
    fingerprint = compute_fingerprint(
        cve_id=payload.cve_id, asset_id=asset.id, path=payload.path, title=payload.title
    )
    existing = (
        await session.execute(select(Finding).where(Finding.fingerprint == fingerprint))
    ).scalar_one_or_none()
    if existing:
        raise HTTPException(status_code=409, detail="a finding with the same fingerprint already exists")
    now = utcnow()
    finding = Finding(
        asset_id=asset.id,
        title=payload.title,
        description=payload.description,
        cve_id=payload.cve_id,
        cwe_ids=payload.cwe_ids,
        cvss_score=payload.cvss_score,
        cvss_vector=payload.cvss_vector,
        severity=severity,
        owasp_category=(
            payload.owasp_category.value
            if payload.owasp_category
            else classify(payload.cwe_ids, f"{payload.title} {payload.description}")
        ),
        state="open",
        fingerprint=fingerprint,
        path=payload.path,
        scanner=payload.scanner,
        first_seen=now,
        last_seen=now,
        sla_due_at=compute_sla_due(now, severity),
        created_at=now,
        updated_at=now,
    )
    session.add(finding)
    await session.flush()
    await write_audit(
        session, request, actor, action="finding.create", entity_type="finding", entity_id=finding.id,
        diff={
            "title": finding.title,
            "severity": finding.severity,
            "asset_id": finding.asset_id,
            "owasp_category": finding.owasp_category,
        },
    )
    await session.commit()
    await session.refresh(finding)
    return finding_to_read(finding, asset.hostname)


@router.get("/export.csv")
@router.get("/export")
async def export_findings_csv(
    severity: str | None = Query(default=None),
    state: str | None = Query(default=None),
    asset_id: str | None = Query(default=None),
    owasp: str | None = Query(default=None),
    search: str | None = Query(default=None, max_length=120),
    overdue: bool | None = Query(default=None),
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> StreamingResponse:
    query, _count = _filtered_query(
        severity=severity, state=state, asset_id=asset_id, owasp=owasp, search=search, overdue=overdue
    )
    rows = (await session.execute(query.order_by(Finding.created_at.desc()).limit(10000))).all()
    records = [
        {
            "id": finding.id,
            "title": finding.title,
            "severity": finding.severity,
            "state": finding.state,
            "asset": hostname,
            "cve_id": finding.cve_id or "",
            "cvss_score": "" if finding.cvss_score is None else finding.cvss_score,
            "owasp_category": finding.owasp_category,
            "sla_due_at": finding.sla_due_at.isoformat() if finding.sla_due_at else "",
            "first_seen": finding.first_seen.isoformat() if finding.first_seen else "",
            "last_seen": finding.last_seen.isoformat() if finding.last_seen else "",
            "path": finding.path or "",
        }
        for finding, hostname in rows
    ]
    return StreamingResponse(
        iter_csv(records, EXPORT_COLUMNS),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="sentinelops-findings.csv"'},
    )


async def _get_finding(session: AsyncSession, finding_id: str) -> tuple[Finding, str]:
    row = (
        await session.execute(
            select(Finding, Asset.hostname)
            .join(Asset, Asset.id == Finding.asset_id)
            .where(Finding.id == finding_id)
        )
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail="finding not found")
    return row[0], row[1]


@router.get("/{finding_id}", response_model=FindingRead)
async def get_finding(
    finding_id: str,
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> FindingRead:
    finding, hostname = await _get_finding(session, finding_id)
    return finding_to_read(finding, hostname)


@router.patch("/{finding_id}/state", response_model=FindingRead)
async def transition_finding_state(
    finding_id: str,
    payload: FindingStateUpdate,
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> FindingRead:
    finding, hostname = await _get_finding(session, finding_id)
    before = finding.state
    try:
        validate_transition(before, payload.state.value)
    except InvalidTransitionError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    finding.state = payload.state.value
    if payload.state.value == "mitigated":
        finding.mitigated_at = utcnow()
    elif payload.state.value == "open":
        finding.mitigated_at = None
    finding.updated_at = utcnow()
    await write_audit(
        session, request, actor, action="finding.state_change", entity_type="finding",
        entity_id=finding.id, diff={"from": before, "to": finding.state},
    )
    await session.commit()
    await session.refresh(finding)
    return finding_to_read(finding, hostname)


@router.delete("/{finding_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_finding(
    finding_id: str,
    request: Request,
    actor: User = Depends(require_role("admin")),
    session: AsyncSession = Depends(get_session),
) -> Response:
    finding, _hostname = await _get_finding(session, finding_id)
    await write_audit(
        session, request, actor, action="finding.delete", entity_type="finding", entity_id=finding.id,
        diff={"title": finding.title, "cve_id": finding.cve_id, "severity": finding.severity},
    )
    await session.delete(finding)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
