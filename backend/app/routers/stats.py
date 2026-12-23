"""Dashboard KPI aggregation."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_session
from ..deps import global_rate_limit, require_role
from ..models import Alert, Asset, Finding, User
from ..schemas import StatsSummary
from ..services.audit_chain import ensure_utc
from ..services.findings import ACTIVE_STATES, RISK_WEIGHTS, SEVERITY_ORDER
from ..services.mapping_owasp2025 import label_for

router = APIRouter(prefix="/stats", tags=["stats"], dependencies=[Depends(global_rate_limit)])


@router.get("/summary", response_model=StatsSummary)
async def stats_summary(
    _: User = Depends(require_role("admin", "analyst", "viewer")),
    session: AsyncSession = Depends(get_session),
) -> StatsSummary:
    now = datetime.now(UTC)
    assets = (
        await session.execute(select(Asset).where(Asset.is_deleted.is_(False)))
    ).scalars().all()
    asset_ids = [asset.id for asset in assets]
    hostname_by_id = {asset.id: asset.hostname for asset in assets}

    findings: list[Finding] = []
    alerts: list[Alert] = []
    if asset_ids:
        findings = list(
            (await session.execute(select(Finding).where(Finding.asset_id.in_(asset_ids)))).scalars().all()
        )
        alerts = list(
            (await session.execute(select(Alert).where(Alert.asset_id.in_(asset_ids)))).scalars().all()
        )

    open_by_severity = {name: 0 for name in SEVERITY_ORDER}
    severity_distribution = {name: 0 for name in SEVERITY_ORDER}
    active_findings = [f for f in findings if f.state in ACTIVE_STATES]
    for finding in findings:
        severity_distribution[finding.severity] = severity_distribution.get(finding.severity, 0) + 1
        if finding.state in ACTIVE_STATES:
            open_by_severity[finding.severity] = open_by_severity.get(finding.severity, 0) + 1

    sla_breaches = sum(
        1
        for finding in active_findings
        if finding.sla_due_at is not None and ensure_utc(finding.sla_due_at) < now
    )

    durations = [
        (ensure_utc(finding.mitigated_at) - ensure_utc(finding.first_seen)).total_seconds() / 3600.0
        for finding in findings
        if finding.mitigated_at is not None and finding.first_seen is not None
    ]
    mttr_hours = round(sum(durations) / len(durations), 2) if durations else None

    alerts_24h = sum(
        1 for alert in alerts if ensure_utc(alert.created_at) >= now - timedelta(hours=24)
    )
    unacknowledged = sum(1 for alert in alerts if not alert.is_acknowledged)

    # Findings discovered per day for the last 14 days (inclusive of today).
    day_counts: Counter[str] = Counter()
    for finding in findings:
        day_counts[ensure_utc(finding.first_seen).date().isoformat()] += 1
    findings_over_time = []
    for offset in range(13, -1, -1):
        day = (now - timedelta(days=offset)).date().isoformat()
        findings_over_time.append({"date": day, "count": day_counts.get(day, 0)})

    # Top-risk assets: weighted count of active findings.
    asset_stats: dict[str, dict] = {}
    for finding in active_findings:
        entry = asset_stats.setdefault(
            finding.asset_id,
            {"asset_id": finding.asset_id, "hostname": hostname_by_id.get(finding.asset_id, "unknown"),
             "risk_score": 0, "critical": 0, "high": 0, "open": 0},
        )
        entry["risk_score"] += RISK_WEIGHTS.get(finding.severity, 0)
        entry["open"] += 1
        if finding.severity == "critical":
            entry["critical"] += 1
        elif finding.severity == "high":
            entry["high"] += 1
    top_risk_assets = sorted(
        asset_stats.values(), key=lambda item: (-item["risk_score"], item["hostname"])
    )[:6]

    recent_alerts = [
        {
            "id": alert.id,
            "rule_id": alert.rule_id,
            "severity": alert.severity,
            "title": alert.title,
            "asset_hostname": hostname_by_id.get(alert.asset_id, "unknown"),
            "is_acknowledged": alert.is_acknowledged,
            "created_at": ensure_utc(alert.created_at).isoformat(),
        }
        for alert in sorted(alerts, key=lambda row: ensure_utc(row.created_at), reverse=True)[:8]
    ]

    owasp_counts: Counter[str] = Counter(f.owasp_category for f in active_findings)
    owasp_distribution = [
        {"category": category, "label": label_for(category), "count": count}
        for category, count in owasp_counts.most_common(10)
    ]

    return StatsSummary(
        total_assets=len(assets),
        total_findings=len(findings),
        open_findings=len(active_findings),
        open_by_severity=open_by_severity,
        severity_distribution=severity_distribution,
        sla_breaches=sla_breaches,
        mttr_hours=mttr_hours,
        alerts_24h=alerts_24h,
        unacknowledged_alerts=unacknowledged,
        findings_over_time=findings_over_time,
        top_risk_assets=top_risk_assets,
        recent_alerts=recent_alerts,
        owasp_distribution=owasp_distribution,
    )
