"""Rule-based, defensive log anomaly detection (pure functions → trivially unit-testable).

Rules
-----
R1  Brute force              >= 5 failed logins from one source IP within 5 minutes (high)
R2  Impossible travel        same user, two countries within 1 hour (critical)
R3  Off-hours privilege change  permission change outside 18:00–06:00 or on a weekend (medium)
R4  Rate anomaly             hourly event count > 10x the asset's 7-day hourly baseline (medium)

Country resolution uses a small offline fixture table so tests and CI never call a
third-party API or send data off the deployment.
"""

from __future__ import annotations

import ipaddress
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

FAILED_LOGIN_TYPES = {"login_failed", "login.failed", "auth_failed", "auth.failed", "failed_login"}
SUCCESS_LOGIN_TYPES = {"login_success", "login.success", "auth_success"}
PRIVILEGE_TYPES = {"permission_change", "privilege_change", "role_change", "permission.change"}

# Offline IP → country fixtures (RFC 5737 documentation ranges). Replace with a MaxMind
# GeoLite2 lookup in production if country-level accuracy is required.
TEST_IP_COUNTRIES: dict[str, str] = {
    "203.0.113.10": "MA",
    "203.0.113.20": "FR",
    "203.0.113.30": "US",
    "203.0.113.40": "MA",
    "203.0.113.41": "JP",
    "203.0.113.42": "DE",
    "198.51.100.5": "US",
    "198.51.100.6": "DE",
    "192.0.2.44": "DE",
    "192.0.2.45": "JP",
}
_LOCAL_COUNTRIES = {"LOCAL", "UNKNOWN"}
_NON_TRAVEL_COUNTRIES = {"LOCAL", "UNKNOWN"}


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def resolve_country(ip: str | None) -> str | None:
    """Resolve an IP to a country code using local rules and the offline fixture table."""
    if not ip:
        return None
    if ip in TEST_IP_COUNTRIES:
        return TEST_IP_COUNTRIES[ip]
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        return "UNKNOWN"
    if address.is_private or address.is_loopback or address.is_link_local or address.is_reserved:
        return "LOCAL"
    return "UNKNOWN"


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    event_type: str = "request"
    level: str = "info"
    message: str = ""
    user: str | None = None
    source_ip: str | None = None
    country: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "timestamp", ensure_utc(self.timestamp))
        object.__setattr__(self, "event_type", (self.event_type or "request").strip().lower())


@dataclass(frozen=True)
class Detection:
    rule_id: str
    severity: str
    title: str
    source_key: str
    details: dict[str, Any] = field(default_factory=dict)
    occurred_at: datetime = field(default_factory=lambda: datetime.now(UTC))


def _event_country(event: Event) -> str | None:
    return event.country or resolve_country(event.source_ip)


# --------------------------------------------------------------------------- R1


def detect_bruteforce(
    events: list[Event], threshold: int = 5, window_seconds: int = 300
) -> list[Detection]:
    """R1: >= ``threshold`` failed logins from one source IP inside ``window_seconds``."""
    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.event_type in FAILED_LOGIN_TYPES and event.source_ip:
            by_ip[event.source_ip].append(event)

    detections: list[Detection] = []
    for ip in sorted(by_ip):
        ordered = sorted(by_ip[ip], key=lambda item: item.timestamp)
        left = 0
        best: tuple[int, int, int] | None = None  # (count, start, end)
        for right, event in enumerate(ordered):
            while (event.timestamp - ordered[left].timestamp).total_seconds() > window_seconds:
                left += 1
            count = right - left + 1
            if count >= threshold and (best is None or count > best[0]):
                best = (count, left, right)
        if best is None:
            continue
        count, start, end = best
        window = ordered[start : end + 1]
        users = sorted({item.user for item in window if item.user})
        detections.append(
            Detection(
                rule_id="R1",
                severity="high",
                title=f"Brute-force login attempts from {ip}",
                source_key=f"ip:{ip}",
                details={
                    "source_ip": ip,
                    "failures": count,
                    "threshold": threshold,
                    "window_seconds": window_seconds,
                    "users": users[:20],
                    "first_seen": window[0].timestamp.isoformat(),
                    "last_seen": window[-1].timestamp.isoformat(),
                },
                occurred_at=window[-1].timestamp,
            )
        )
    return detections


# --------------------------------------------------------------------------- R2


def detect_impossible_travel(events: list[Event], window_seconds: int = 3600) -> list[Detection]:
    """R2: one user authenticates successfully from two different countries within an hour."""
    by_user: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.event_type in SUCCESS_LOGIN_TYPES and event.user:
            country = _event_country(event)
            if country and country not in _NON_TRAVEL_COUNTRIES:
                by_user[event.user].append(event)

    detections: list[Detection] = []
    for user in sorted(by_user):
        ordered = sorted(by_user[user], key=lambda item: item.timestamp)
        found: tuple[Event, Event] | None = None
        for first_index, first in enumerate(ordered):
            first_country = _event_country(first)
            for second in ordered[first_index + 1 :]:
                delta = (second.timestamp - first.timestamp).total_seconds()
                if delta > window_seconds:
                    break
                second_country = _event_country(second)
                if second_country and second_country != first_country:
                    found = (first, second)
                    break
            if found:
                break
        if not found:
            continue
        first, second = found
        minutes = round((second.timestamp - first.timestamp).total_seconds() / 60.0, 1)
        detections.append(
            Detection(
                rule_id="R2",
                severity="critical",
                title=f"Impossible travel detected for {user}",
                source_key=f"user:{user}",
                details={
                    "user": user,
                    "from_country": _event_country(first),
                    "to_country": _event_country(second),
                    "from_ip": first.source_ip,
                    "to_ip": second.source_ip,
                    "minutes_between": minutes,
                    "first_seen": first.timestamp.isoformat(),
                    "last_seen": second.timestamp.isoformat(),
                },
                occurred_at=second.timestamp,
            )
        )
    return detections


# --------------------------------------------------------------------------- R3


def is_off_hours(timestamp: datetime) -> bool:
    """True outside 18:00–06:00 UTC or on Saturday / Sunday."""
    moment = ensure_utc(timestamp)
    return moment.weekday() >= 5 or moment.hour >= 18 or moment.hour < 6


def detect_privilege_escalation_offhours(events: list[Event]) -> list[Detection]:
    """R3: permission-change events outside the change window."""
    by_user: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        if event.event_type in PRIVILEGE_TYPES and is_off_hours(event.timestamp):
            by_user[event.user or "unknown"].append(event)

    detections: list[Detection] = []
    for user in sorted(by_user):
        ordered = sorted(by_user[user], key=lambda item: item.timestamp)
        detections.append(
            Detection(
                rule_id="R3",
                severity="medium",
                title=f"Off-hours permission change for {user}",
                source_key=f"user:{user}",
                details={
                    "user": user,
                    "changes": len(ordered),
                    "timestamps": [item.timestamp.isoformat() for item in ordered[:10]],
                    "first_seen": ordered[0].timestamp.isoformat(),
                    "last_seen": ordered[-1].timestamp.isoformat(),
                },
                occurred_at=ordered[-1].timestamp,
            )
        )
    return detections


# --------------------------------------------------------------------------- R4


def detect_rate_anomaly(
    events: list[Event], baseline_hourly: float = 0.0, factor: float = 10.0
) -> list[Detection]:
    """R4: an hourly event count above ``factor`` × the 7-day hourly baseline."""
    if not events:
        return []
    threshold = factor * max(float(baseline_hourly or 0.0), 1.0)
    buckets: Counter[datetime] = Counter()
    for event in events:
        bucket = event.timestamp.replace(minute=0, second=0, microsecond=0)
        buckets[bucket] += 1
    if not buckets:
        return []
    hour, count = max(buckets.items(), key=lambda pair: (pair[1], pair[0]))
    if count <= threshold:
        return []
    return [
        Detection(
            rule_id="R4",
            severity="medium",
            title=f"Request rate anomaly: {count} events in one hour",
            source_key="asset-rate",
            details={
                "hour": hour.isoformat(),
                "count": count,
                "baseline_hourly": round(float(baseline_hourly or 0.0), 3),
                "threshold": round(threshold, 3),
                "factor": factor,
            },
            occurred_at=hour + timedelta(hours=1),
        )
    ]


def analyze_batch(events: list[Event], baseline_hourly: float = 0.0) -> list[Detection]:
    """Run all four rules over one ingestion batch."""
    detections: list[Detection] = []
    detections.extend(detect_bruteforce(events))
    detections.extend(detect_impossible_travel(events))
    detections.extend(detect_privilege_escalation_offhours(events))
    detections.extend(detect_rate_anomaly(events, baseline_hourly))
    return detections
