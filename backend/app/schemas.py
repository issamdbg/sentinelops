"""Pydantic v2 request/response schemas (strict, extra fields forbidden)."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any, Generic, TypeVar

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator, model_validator

from .models import (
    Criticality,
    FindingState,
    OwaspCategory,
    Role,
    Severity,
)
from .security import validate_password

T = TypeVar("T")

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
HOSTNAME_PATTERN = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63})*$"
)

_ALLOWED_NETWORKS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
]


def validate_private_ip(value: str) -> str:
    """Accept only private, loopback or link-local addresses (RFC 1918 / 4193 / 3927)."""
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError("must be a valid IP address") from exc
    if not any(address in network for network in _ALLOWED_NETWORKS):
        raise ValueError("must be a private, loopback or link-local IP address")
    return str(address)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", from_attributes=True, str_strip_whitespace=True)


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int
    pages: int


# ---------------------------------------------------------------------- auth/users


class UserRead(StrictModel):
    id: str
    email: str
    full_name: str
    role: str
    is_active: bool
    totp_enabled: bool
    created_at: datetime


class UserCreate(StrictModel):
    email: EmailStr
    full_name: str = Field(default="", max_length=120)
    password: str = Field(min_length=12, max_length=128)
    role: Role = Role.VIEWER

    @field_validator("password")
    @classmethod
    def _password_policy(cls, value: str, info: Any) -> str:
        # Email is not necessarily validated yet; run base policy here, email check below.
        return validate_password(value)

    @model_validator(mode="after")
    def _password_not_email(self) -> "UserCreate":
        validate_password(self.password, str(self.email))
        return self


class BootstrapRequest(StrictModel):
    email: EmailStr
    full_name: str = Field(default="Administrator", max_length=120)
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def _password_policy(cls, value: str) -> str:
        return validate_password(value)

    @model_validator(mode="after")
    def _password_not_email(self) -> "BootstrapRequest":
        validate_password(self.password, str(self.email))
        return self


class UserUpdate(StrictModel):
    full_name: str | None = Field(default=None, max_length=120)
    role: Role | None = None
    is_active: bool | None = None


class LoginRequest(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class MfaVerifyRequest(StrictModel):
    mfa_token: str = Field(min_length=10, max_length=2048)
    code: str = Field(min_length=6, max_length=32)


class RefreshRequest(StrictModel):
    refresh_token: str = Field(min_length=20, max_length=512)


class LogoutRequest(StrictModel):
    refresh_token: str | None = Field(default=None, max_length=512)
    all_sessions: bool = False


class MfaEnableRequest(StrictModel):
    code: str = Field(min_length=6, max_length=10)


class MfaDisableRequest(StrictModel):
    password: str = Field(min_length=1, max_length=128)


class TokenResponse(StrictModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserRead


class MfaRequiredResponse(StrictModel):
    mfa_required: bool = True
    mfa_token: str


class MfaEnrollResponse(StrictModel):
    secret: str
    provisioning_uri: str


class MfaConfirmResponse(StrictModel):
    backup_codes: list[str]


class SessionRead(StrictModel):
    id: str
    ip: str | None = None
    user_agent: str | None = None
    created_at: datetime
    expires_at: datetime
    current: bool = False


# -------------------------------------------------------------------------- assets


class AssetCreate(StrictModel):
    hostname: str = Field(min_length=1, max_length=255)
    ip: str
    os: str = Field(default="unknown", max_length=120)
    criticality: Criticality = Criticality.MEDIUM
    owner_id: str | None = Field(default=None, max_length=36)
    tags: list[str] = Field(default_factory=list, max_length=20)

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value: str) -> str:
        if not HOSTNAME_PATTERN.match(value):
            raise ValueError("invalid hostname")
        return value.lower()

    @field_validator("ip")
    @classmethod
    def _ip(cls, value: str) -> str:
        return validate_private_ip(value)

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for tag in value:
            normalized = tag.strip().lower()
            if not normalized or len(normalized) > 32:
                raise ValueError("tags must be 1-32 characters long")
            if normalized not in cleaned:
                cleaned.append(normalized)
        return cleaned


class AssetUpdate(StrictModel):
    hostname: str | None = Field(default=None, min_length=1, max_length=255)
    ip: str | None = None
    os: str | None = Field(default=None, max_length=120)
    criticality: Criticality | None = None
    owner_id: str | None = Field(default=None, max_length=36)
    tags: list[str] | None = Field(default=None, max_length=20)

    @field_validator("hostname")
    @classmethod
    def _hostname(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not HOSTNAME_PATTERN.match(value):
            raise ValueError("invalid hostname")
        return value.lower()

    @field_validator("ip")
    @classmethod
    def _ip(cls, value: str | None) -> str | None:
        return validate_private_ip(value) if value is not None else None

    @field_validator("tags")
    @classmethod
    def _tags(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        cleaned: list[str] = []
        for tag in value:
            normalized = tag.strip().lower()
            if not normalized or len(normalized) > 32:
                raise ValueError("tags must be 1-32 characters long")
            if normalized not in cleaned:
                cleaned.append(normalized)
        return cleaned


class AssetRead(StrictModel):
    id: str
    hostname: str
    ip: str
    os: str
    criticality: str
    owner_id: str | None = None
    tags: list[str] = Field(default_factory=list)
    api_key_prefix: str | None = None
    api_key_created_at: datetime | None = None
    api_key_last_used_at: datetime | None = None
    open_findings: int = 0
    critical_findings: int = 0
    is_deleted: bool = False
    created_at: datetime
    updated_at: datetime


class AssetApiKeyResponse(StrictModel):
    asset_id: str
    api_key: str
    prefix: str
    created_at: datetime
    message: str = "Store this key now; it will not be shown again."


class AssetOptions(StrictModel):
    assets: list[dict[str, str]]


# ------------------------------------------------------------------------ findings


class FindingCreate(StrictModel):
    asset_id: str = Field(min_length=1, max_length=36)
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=5000)
    cve_id: str | None = Field(default=None, max_length=32)
    cwe_ids: list[str] = Field(default_factory=list, max_length=20)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = Field(default=None, max_length=255)
    severity: Severity | None = None
    owasp_category: OwaspCategory | None = None
    path: str | None = Field(default=None, max_length=512)
    scanner: str = Field(default="manual", max_length=32)

    @field_validator("cve_id")
    @classmethod
    def _cve(cls, value: str | None) -> str | None:
        if value in (None, ""):
            return None
        normalized = value.strip().upper()
        if not CVE_PATTERN.match(normalized):
            raise ValueError("cve_id must look like CVE-2026-12345")
        return normalized


class FindingStateUpdate(StrictModel):
    state: FindingState


class FindingRead(StrictModel):
    id: str
    asset_id: str
    asset_hostname: str | None = None
    title: str
    description: str
    cve_id: str | None = None
    cwe_ids: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None
    severity: str
    owasp_category: str
    owasp_label: str | None = None
    state: str
    fingerprint: str
    path: str | None = None
    scanner: str
    first_seen: datetime
    last_seen: datetime
    sla_due_at: datetime | None = None
    is_overdue: bool = False
    mitigated_at: datetime | None = None
    created_at: datetime
    updated_at: datetime


# ------------------------------------------------------------------------- imports


class ImportSummary(StrictModel):
    scanner: str
    scan_date: datetime
    total_processed: int
    created: int
    updated: int
    findings: list[FindingRead] = Field(default_factory=list)


class GenericFindingIn(StrictModel):
    title: str = Field(min_length=1, max_length=300)
    cve: str | None = None
    cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
    description: str = Field(default="", max_length=5000)
    asset_hostname: str | None = None
    path: str | None = None
    cwe: list[str] | str | None = None
    cwe_ids: list[str] | None = None
    severity: str | None = None
    owasp: str | None = None
    owasp_category: str | None = None


class GenericImport(StrictModel):
    scan_date: datetime | str | None = None
    asset_hostname: str | None = None
    findings: list[GenericFindingIn] = Field(min_length=1, max_length=2000)


# ---------------------------------------------------------------------------- logs


class LogEventIn(StrictModel):
    timestamp: datetime | str
    level: str = Field(default="info", max_length=16)
    message: str = Field(default="", max_length=2000)
    user: str | None = Field(default=None, max_length=120)
    source_ip: str | None = Field(default=None, max_length=64)
    country: str | None = Field(default=None, max_length=8)
    event_type: str = Field(default="request", max_length=48)


class LogBatchIn(StrictModel):
    events: list[LogEventIn] = Field(min_length=1, max_length=5000)


class LogBatchResponse(StrictModel):
    accepted: int
    alerts_created: int
    alerts_updated: int
    alerts: list[dict[str, Any]] = Field(default_factory=list)


class LogEventRead(StrictModel):
    id: str
    asset_id: str
    timestamp: datetime
    level: str
    message: str
    user: str | None = None
    source_ip: str | None = None
    country: str | None = None
    event_type: str
    created_at: datetime


# -------------------------------------------------------------------------- alerts


class AlertRead(StrictModel):
    id: str
    asset_id: str
    asset_hostname: str | None = None
    rule_id: str
    severity: str
    title: str
    details: dict[str, Any] = Field(default_factory=dict)
    count: int
    is_acknowledged: bool
    acknowledged_by: str | None = None
    acknowledged_at: datetime | None = None
    first_seen_at: datetime
    last_seen_at: datetime
    created_at: datetime


class AlertAckResponse(StrictModel):
    id: str
    is_acknowledged: bool
    acknowledged_at: datetime | None = None


# --------------------------------------------------------------------------- audit


class AuditRead(StrictModel):
    id: int
    actor_id: str | None = None
    actor_email: str | None = None
    action: str
    entity_type: str
    entity_id: str | None = None
    diff: dict[str, Any] = Field(default_factory=dict)
    ip: str | None = None
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditVerifyResponse(StrictModel):
    valid: bool
    checked: int
    total: int
    first_broken_id: int | None = None
    reason: str | None = None


# --------------------------------------------------------------------------- stats


class StatsSummary(StrictModel):
    total_assets: int
    total_findings: int
    open_findings: int
    open_by_severity: dict[str, int]
    severity_distribution: dict[str, int]
    sla_breaches: int
    mttr_hours: float | None = None
    alerts_24h: int
    unacknowledged_alerts: int
    findings_over_time: list[dict[str, Any]]
    top_risk_assets: list[dict[str, Any]]
    recent_alerts: list[dict[str, Any]]
    owasp_distribution: list[dict[str, Any]]
