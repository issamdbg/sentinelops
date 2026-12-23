"""Defensive scanner import endpoints (Trivy, OWASP ZAP, generic JSON)."""

from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..deps import global_rate_limit, require_role
from ..models import Asset, Finding, User, utcnow
from ..schemas import ImportSummary
from ..services.audit_chain import ensure_utc
from ..services.findings import compute_fingerprint, compute_sla_due, resolve_severity
from ..services.importers import ImportParseError, NormalizedFinding, parse_import
from ..services.mapping_owasp2025 import classify
from .common import finding_to_read, write_audit

router = APIRouter(prefix="/imports", tags=["imports"], dependencies=[Depends(global_rate_limit)])

SUPPORTED = {"trivy", "zap", "generic"}


class _ImportCounters:
    def __init__(self) -> None:
        self.created = 0
        self.updated = 0


async def _upsert_finding(
    session: AsyncSession,
    asset: Asset,
    item: NormalizedFinding,
    *,
    scan_date: datetime,
    existing: dict[str, Finding],
    now: datetime,
    touched: list[tuple[Finding, str]],
    counters: _ImportCounters | None = None,
) -> None:
    fingerprint = compute_fingerprint(
        cve_id=item.cve_id, asset_id=asset.id, path=item.path, title=item.title
    )
    current = existing.get(fingerprint)
    severity = resolve_severity(
        cvss_score=item.cvss_score, hint=item.severity_hint, fallback="medium"
    )
    owasp = item.owasp_category or classify(item.cwe_ids, f"{item.title} {item.description}")
    if current is not None:
        last_seen = ensure_utc(current.last_seen)
        if scan_date > last_seen:
            current.last_seen = scan_date
        if item.cvss_score is not None:
            current.cvss_score = item.cvss_score
        if item.cvss_vector:
            current.cvss_vector = item.cvss_vector
        if item.description and not current.description:
            current.description = item.description
        if item.severity_hint or item.cvss_score is not None:
            current.severity = severity
        current.owasp_category = owasp
        current.updated_at = now
        if counters:
            counters.updated += 1
        touched.append((current, asset.hostname))
        return
    finding = Finding(
        asset_id=asset.id,
        title=item.title,
        description=item.description,
        cve_id=item.cve_id,
        cwe_ids=item.cwe_ids,
        cvss_score=item.cvss_score,
        cvss_vector=item.cvss_vector,
        severity=severity,
        owasp_category=owasp,
        state="open",
        fingerprint=fingerprint,
        path=item.path,
        scanner=item.scanner,
        first_seen=scan_date,
        last_seen=scan_date,
        sla_due_at=compute_sla_due(scan_date, severity),
        created_at=now,
        updated_at=now,
    )
    session.add(finding)
    await session.flush()
    existing[fingerprint] = finding
    if counters:
        counters.created += 1
    touched.append((finding, asset.hostname))


async def _execute_import(
    scanner: str, request: Request, actor: User, session: AsyncSession
) -> ImportSummary:
    if scanner not in SUPPORTED:
        raise HTTPException(status_code=404, detail="unsupported scanner")
    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=422, detail="request body must be valid JSON") from exc
    try:
        parsed = parse_import(scanner, payload)
    except ImportParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    if not parsed.findings:
        raise HTTPException(status_code=422, detail="scan payload did not contain any findings")

    hostnames = sorted({item.asset_hostname.lower() for item in parsed.findings})
    assets = (
        await session.execute(
            select(Asset).where(
                func.lower(Asset.hostname).in_(hostnames), Asset.is_deleted.is_(False)
            )
        )
    ).scalars().all()
    by_host = {asset.hostname.lower(): asset for asset in assets}
    missing = [host for host in hostnames if host not in by_host]
    if missing:
        raise HTTPException(
            status_code=422,
            detail=f"asset(s) not registered: {', '.join(missing[:5])}. Register the asset first.",
        )

    existing_by_asset: dict[str, dict[str, Finding]] = {}
    for asset in assets:
        rows = (
            await session.execute(select(Finding).where(Finding.asset_id == asset.id))
        ).scalars().all()
        existing_by_asset[asset.id] = {row.fingerprint: row for row in rows}

    counters = _ImportCounters()
    touched: list[tuple[Finding, str]] = []
    now = utcnow()
    scan_date = ensure_utc(parsed.scan_date)
    for item in parsed.findings:
        asset = by_host[item.asset_hostname.lower()]
        await _upsert_finding(
            session,
            asset,
            item,
            scan_date=scan_date,
            existing=existing_by_asset[asset.id],
            now=now,
            touched=touched,
            counters=counters,
        )

    await write_audit(
        session,
        request,
        actor,
        action="import.create",
        entity_type="import",
        entity_id=None,
        diff={
            "scanner": scanner,
            "processed": len(parsed.findings),
            "created": counters.created,
            "updated": counters.updated,
            "assets": hostnames[:20],
        },
    )
    await session.commit()
    for finding, _hostname in touched:
        await session.refresh(finding)
    return ImportSummary(
        scanner=scanner,
        scan_date=scan_date,
        total_processed=len(parsed.findings),
        created=counters.created,
        updated=counters.updated,
        findings=[finding_to_read(f, host) for f, host in touched],
    )


@router.post("/trivy", response_model=ImportSummary)
async def import_trivy(
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> ImportSummary:
    return await _execute_import("trivy", request, actor, session)


@router.post("/zap", response_model=ImportSummary)
async def import_zap(
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> ImportSummary:
    return await _execute_import("zap", request, actor, session)


@router.post("/generic", response_model=ImportSummary)
async def import_generic(
    request: Request,
    actor: User = Depends(require_role("admin", "analyst")),
    session: AsyncSession = Depends(get_session),
) -> ImportSummary:
    return await _execute_import("generic", request, actor, session)
