"""Findings domain logic: CVSS severity, SLA, fingerprints and state transitions."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta

from ..models import Finding, Severity

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]
SEVERITY_RANK = {name: index for index, name in enumerate(SEVERITY_ORDER)}

SLA_DAYS: dict[str, int | None] = {
    "critical": 7,
    "high": 30,
    "medium": 90,
    "low": 180,
    "info": None,
}

RISK_WEIGHTS: dict[str, int] = {
    "critical": 10,
    "high": 6,
    "medium": 3,
    "low": 1,
    "info": 0,
}

ACTIVE_STATES = ("open", "triaged", "in_progress")

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "open": {"triaged", "in_progress", "mitigated", "accepted_risk"},
    "triaged": {"in_progress", "mitigated", "accepted_risk"},
    "in_progress": {"triaged", "mitigated", "accepted_risk"},
    "mitigated": {"open"},
    "accepted_risk": {"open", "mitigated"},
}


class InvalidTransitionError(ValueError):
    def __init__(self, current: str, requested: str) -> None:
        super().__init__(f"transition from '{current}' to '{requested}' is not allowed")
        self.current = current
        self.requested = requested


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def severity_from_cvss(score: float | None) -> str | None:
    if score is None:
        return None
    if score >= 9.0:
        return Severity.CRITICAL.value
    if score >= 7.0:
        return Severity.HIGH.value
    if score >= 4.0:
        return Severity.MEDIUM.value
    if score > 0.0:
        return Severity.LOW.value
    return Severity.INFO.value


def normalize_severity(value: str | None, fallback: str = "medium") -> str:
    if value:
        lowered = value.strip().lower()
        if lowered in SEVERITY_RANK:
            return lowered
    return fallback


def resolve_severity(
    *,
    cvss_score: float | None,
    hint: str | None,
    fallback: str = "medium",
) -> str:
    """Use CVSS when available, otherwise the scanner's severity hint."""
    from_cvss = severity_from_cvss(cvss_score)
    if from_cvss:
        return from_cvss
    return normalize_severity(hint, fallback)


def compute_sla_due(first_seen: datetime, severity: str) -> datetime | None:
    days = SLA_DAYS.get(severity)
    if days is None:
        return None
    return ensure_utc(first_seen) + timedelta(days=days)


def compute_fingerprint(
    *,
    cve_id: str | None,
    asset_id: str,
    path: str | None,
    title: str,
) -> str:
    """Deterministic dedup key: SHA-256(cve | asset | path).

    When a finding has no CVE id the normalised title takes its place so re-uploading
    the same scanner alert still deduplicates.
    """
    key = cve_id.strip().upper() if cve_id else f"title:{' '.join(title.lower().split())}"
    raw = f"{key}|{asset_id}|{(path or '').strip()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def validate_transition(current: str, requested: str) -> None:
    if current == requested:
        raise InvalidTransitionError(current, requested)
    if requested not in ALLOWED_TRANSITIONS.get(current, set()):
        raise InvalidTransitionError(current, requested)


def is_sla_breached(finding: Finding, now: datetime | None = None) -> bool:
    if finding.sla_due_at is None:
        return False
    if finding.state not in ACTIVE_STATES:
        return False
    moment = ensure_utc(now or datetime.now(UTC))
    return ensure_utc(finding.sla_due_at) < moment


def is_overdue(finding: Finding, now: datetime | None = None) -> bool:
    if finding.sla_due_at is None or finding.state in {"mitigated", "accepted_risk"}:
        return False
    return ensure_utc(finding.sla_due_at) < ensure_utc(now or datetime.now(UTC))
