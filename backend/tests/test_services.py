"""Unit tests for pure domain services and security primitives."""

from __future__ import annotations

import asyncio
import hashlib
import io
from datetime import UTC, datetime, timedelta

import jwt
import pyotp
import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.models import AuditEvent, Base, Finding, Severity
from app.security import (
    consume_backup_code,
    create_access_token,
    create_mfa_token,
    decode_token,
    generate_backup_codes,
    generate_refresh_token,
    generate_totp_secret,
    hash_backup_codes,
    hash_password,
    hash_refresh_token,
    random_api_key,
    validate_password,
    verify_password,
    verify_totp,
)
from app.services.audit_chain import (
    GENESIS_HASH,
    append_audit,
    canonical_json,
    compute_entry_hash,
    verify_chain,
)
from app.services.exporters import iter_csv, sanitize_csv_value
from app.services.findings import (
    InvalidTransitionError,
    compute_fingerprint,
    compute_sla_due,
    is_overdue,
    is_sla_breached,
    resolve_severity,
    severity_from_cvss,
    validate_transition,
)
from app.services.importers import ImportParseError, parse_generic, parse_import, parse_trivy, parse_zap
from app.services.log_analysis import (
    Event,
    analyze_batch,
    detect_bruteforce,
    detect_impossible_travel,
    detect_privilege_escalation_offhours,
    detect_rate_anomaly,
    is_off_hours,
    resolve_country,
)
from app.services.mapping_owasp2025 import (
    CWE_TO_OWASP,
    OWASP_2025,
    classify,
    label_for,
    map_cwe,
    map_cwes,
    map_text_hint,
    parse_cwe,
)

NOW = datetime(2026, 12, 23, 10, 0, tzinfo=UTC)


# ------------------------------------------------------------------ findings rules


def test_severity_from_cvss_bands():
    assert severity_from_cvss(None) is None
    assert severity_from_cvss(9.0) == Severity.CRITICAL.value
    assert severity_from_cvss(7.0) == Severity.HIGH.value
    assert severity_from_cvss(4.0) == Severity.MEDIUM.value
    assert severity_from_cvss(0.1) == Severity.LOW.value
    assert severity_from_cvss(0.0) == Severity.INFO.value


def test_resolve_severity_prefers_cvss_then_hint():
    assert resolve_severity(cvss_score=9.4, hint="low") == "critical"
    assert resolve_severity(cvss_score=None, hint="HIGH") == "high"
    assert resolve_severity(cvss_score=None, hint="bogus", fallback="low") == "low"
    assert resolve_severity(cvss_score=None, hint=None) == "medium"


def test_sla_due_dates():
    assert compute_sla_due(NOW, "critical") == NOW + timedelta(days=7)
    assert compute_sla_due(NOW, "high") == NOW + timedelta(days=30)
    assert compute_sla_due(NOW, "medium") == NOW + timedelta(days=90)
    assert compute_sla_due(NOW, "low") == NOW + timedelta(days=180)
    assert compute_sla_due(NOW, "info") is None


def test_fingerprint_is_deterministic_and_normalises_cve():
    first = compute_fingerprint(cve_id="cve-2026-1234", asset_id="a1", path="/x", title="SQLi")
    second = compute_fingerprint(cve_id=" CVE-2026-1234 ", asset_id="a1", path="/x", title="Other")
    assert first == second
    no_cve = compute_fingerprint(cve_id=None, asset_id="a1", path="/x", title="  SQLi   Title ")
    no_cve_2 = compute_fingerprint(cve_id=None, asset_id="a1", path="/x", title="sqli title")
    assert no_cve == no_cve_2


def test_transitions_and_overdue():
    validate_transition("open", "triaged")
    validate_transition("mitigated", "open")
    with pytest.raises(InvalidTransitionError):
        validate_transition("open", "open")
    with pytest.raises(InvalidTransitionError):
        validate_transition("open", "unknown")
    with pytest.raises(InvalidTransitionError):
        validate_transition("mitigated", "in_progress")

    finding = Finding(
        asset_id="a", title="t", fingerprint="f", state="open", severity="high",
        first_seen=NOW - timedelta(days=20), last_seen=NOW, sla_due_at=NOW - timedelta(days=1),
    )
    assert is_overdue(finding, NOW) is True
    assert is_sla_breached(finding, NOW) is True
    finding.state = "mitigated"
    assert is_overdue(finding, NOW) is False
    assert is_sla_breached(finding, NOW) is False
    finding.state = "open"
    finding.sla_due_at = None
    assert is_overdue(finding, NOW) is False
    assert is_overdue(finding, NOW) is False
    # Naive datetimes are coerced to UTC.
    finding.sla_due_at = datetime(2026, 12, 22, 10, 0)
    assert is_overdue(finding, NOW) is True


# ------------------------------------------------------------------ OWASP mapping


def test_owasp_mapping_has_ten_categories_and_cwe_lookup():
    assert set(OWASP_2025) == {f"A{i:02d}" for i in range(1, 11)}
    assert "A02" in OWASP_2025["A02"] and "Misconfiguration" in OWASP_2025["A02"]
    assert "A03" in OWASP_2025["A03"] and "Supply Chain" in OWASP_2025["A03"]
    assert map_cwe("CWE-89") == "A05"
    assert map_cwe(79) == "A05"
    assert map_cwe("CWE-639") == "A01"
    assert map_cwe("not-a-cwe") is None
    assert parse_cwe("CWE-1104") == 1104
    assert parse_cwe(0) is None
    assert map_cwes([None, "CWE-999999", "CWE-22"]) == "A01"  # type: ignore[list-item]
    assert classify(["CWE-89"]) == "A05"
    assert classify(["CWE-999999"], "SQL injection in search") == "A05"
    assert classify([], "missing content security policy header") == "A02"
    assert classify([], "completely unknown text") == "A06"
    assert map_text_hint("outdated component") == "A03"
    assert map_text_hint("weak cipher") == "A04"
    assert map_text_hint("authentication failure") == "A07"
    assert map_text_hint("deserialization") == "A08"
    assert map_text_hint("missing audit logging") == "A09"
    assert map_text_hint("unhandled exception") == "A10"
    assert label_for("a01").startswith("A01")
    assert label_for("zzz") == OWASP_2025["A06"]
    # No duplicate keys survive by definition; spot check representative values.
    assert CWE_TO_OWASP[89] == "A05" and CWE_TO_OWASP[22] == "A01"


# ---------------------------------------------------------------------- importers


def test_parse_generic_and_errors():
    parsed = parse_generic(
        {
            "scan_date": "2026-11-10",
            "asset_hostname": "api-prod-01",
            "findings": [
                {
                    "title": "SQL Injection in /api/v1/search",
                    "cve": "CVE-2026-12345",
                    "cvss": 9.1,
                    "path": "/api/v1/search",
                    "cwe": ["CWE-89"],
                    "description": "<b>Boolean-based SQLi</b>",
                }
            ],
        }
    )
    assert parsed.scanner == "generic"
    assert parsed.findings[0].cve_id == "CVE-2026-12345"
    assert parsed.findings[0].cwe_ids == ["CWE-89"]
    assert parsed.findings[0].description == "Boolean-based SQLi"
    assert parsed.findings[0].severity_hint is None

    with pytest.raises(ImportParseError):
        parse_generic([])
    with pytest.raises(ImportParseError):
        parse_generic({"findings": [{"title": ""}]})
    with pytest.raises(ImportParseError):
        parse_generic({"findings": [{"title": "x"}]})
    with pytest.raises(ImportParseError):
        parse_generic({"findings": [{"title": "x", "asset_hostname": "h", "cvss": 11}]})
    with pytest.raises(ImportParseError):
        parse_generic({"findings": [{"title": "x", "asset_hostname": "h", "cve": "BAD"}]})
    with pytest.raises(ImportParseError):
        parse_generic({"findings": [{"title": "x", "asset_hostname": "h", "owasp": "Z99"}]})
    with pytest.raises(ImportParseError):
        parse_generic({"scan_date": "not-a-date", "findings": [{"title": "x", "asset_hostname": "h"}]})
    with pytest.raises(ImportParseError):
        parse_import("nessus", {})


def test_parse_trivy():
    payload = {
        "ArtifactName": "registry.local/app:1.0",
        "CreatedAt": "2026-12-01T10:00:00Z",
        "Results": [
            {
                "Target": "app/package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-50001",
                        "Title": "OpenSSL flaw",
                        "Description": "Memory issue",
                        "Severity": "HIGH",
                        "CweIDs": ["CWE-787"],
                        "CVSS": {"nvd": {"V3Score": 7.4, "V3Vector": "CVSS:3.1/AV:N"}},
                    },
                    {
                        "VulnerabilityID": "GHSA-xxxx",
                        "Title": "Library issue",
                        "Severity": "LOW",
                        "CVSS": {"nvd": {"V4Score": 2.1}},
                    },
                ],
            }
        ],
    }
    parsed = parse_trivy(payload)
    assert len(parsed.findings) == 2
    assert parsed.findings[0].cve_id == "CVE-2026-50001"
    assert parsed.findings[0].cvss_score == 7.4
    assert parsed.findings[1].cve_id is None
    assert parsed.findings[1].cvss_score == 2.1
    with pytest.raises(ImportParseError):
        parse_trivy({"Results": []})
    with pytest.raises(ImportParseError):
        parse_trivy({"ArtifactName": "x", "Results": "bad"})


def test_parse_zap():
    payload = {
        "site": [
            {
                "@name": "https://app.internal:8443",
                "alerts": [
                    {
                        "alert": "Missing Anti-clickjacking Header",
                        "riskcode": "2",
                        "cweid": "1021",
                        "desc": "No X-Frame-Options",
                        "instances": [{"uri": "https://app.internal/"}, {"uri": "https://app.internal/login"}],
                    },
                    {"alert": "Cookie without SameSite", "riskcode": "1", "cweid": "-1", "instances": []},
                ],
            }
        ]
    }
    parsed = parse_zap(payload)
    assert parsed.scanner == "zap"
    assert len(parsed.findings) == 3
    assert parsed.findings[0].asset_hostname == "app.internal"
    assert parsed.findings[0].severity_hint == "medium"
    assert parsed.findings[2].cwe_ids == []
    with pytest.raises(ImportParseError):
        parse_zap({})
    with pytest.raises(ImportParseError):
        parse_zap({"site": {"@name": ""}})


# ------------------------------------------------------------------ log analytics


def _events(kind: str, count: int, start: datetime, ip: str = "203.0.113.10", **extra) -> list[Event]:
    return [
        Event(
            timestamp=start + timedelta(seconds=index * 10),
            event_type=kind,
            source_ip=ip,
            **extra,
        )
        for index in range(count)
    ]


def test_r1_bruteforce_positive_and_negative():
    assert detect_bruteforce(_events("login_failed", 4, NOW)) == []
    events = _events("login_failed", 5, NOW, user="alice")
    detections = detect_bruteforce(events)
    assert len(detections) == 1
    assert detections[0].rule_id == "R1"
    assert detections[0].severity == "high"
    assert detections[0].details["failures"] == 5
    # Spread beyond 5 minutes: no sliding window has 5 failures.
    spread = [event for index, event in enumerate(events) for event in [event]]
    for index, event in enumerate(spread):
        object.__setattr__(event, "timestamp", NOW + timedelta(minutes=index * 2))
    assert detect_bruteforce(spread) == []


def test_r2_impossible_travel():
    events = [
        Event(timestamp=NOW, event_type="login_success", user="alice", source_ip="203.0.113.10", country="MA"),
        Event(timestamp=NOW + timedelta(minutes=20), event_type="login_success", user="alice", source_ip="203.0.113.20", country="FR"),
    ]
    detections = detect_impossible_travel(events)
    assert len(detections) == 1
    assert detections[0].rule_id == "R2"
    assert detections[0].severity == "critical"
    # Same country → no alert.
    same = [events[0], Event(timestamp=NOW + timedelta(minutes=10), event_type="login_success", user="alice", source_ip="203.0.113.40")]
    assert detect_impossible_travel(same) == []
    # More than an hour → no alert.
    late = Event(timestamp=NOW + timedelta(hours=2), event_type="login_success", user="alice", source_ip="203.0.113.20", country="FR")
    assert detect_impossible_travel([events[0], late]) == []
    # LOCAL/UNKNOWN addresses are ignored.
    local = Event(timestamp=NOW, event_type="login_success", user="bob", source_ip="10.0.0.5")
    assert detect_impossible_travel([local, events[1]]) == []
    assert resolve_country(None) is None
    assert resolve_country("10.0.0.1") == "LOCAL"
    assert resolve_country("not-an-ip") == "UNKNOWN"
    assert resolve_country("8.8.8.8") == "UNKNOWN"


def test_r3_offhours_privilege_change():
    assert is_off_hours(datetime(2026, 12, 23, 12, 0, tzinfo=UTC)) is False
    assert is_off_hours(datetime(2026, 12, 23, 20, 0, tzinfo=UTC)) is True
    assert is_off_hours(datetime(2026, 12, 26, 12, 0, tzinfo=UTC)) is True  # Saturday
    day_event = Event(timestamp=datetime(2026, 12, 23, 11, 0, tzinfo=UTC), event_type="permission_change", user="alice")
    assert detect_privilege_escalation_offhours([day_event]) == []
    night = Event(timestamp=datetime(2026, 12, 23, 23, 0, tzinfo=UTC), event_type="permission_change", user="alice")
    detections = detect_privilege_escalation_offhours([night])
    assert len(detections) == 1
    assert detections[0].rule_id == "R3"
    assert detections[0].details["changes"] == 1
    # Multiple events from an unknown user are grouped.
    unknown = Event(timestamp=datetime(2026, 12, 26, 23, 0, tzinfo=UTC), event_type="role_change")
    assert detect_privilege_escalation_offhours([unknown])[0].source_key == "user:unknown"


def test_r4_rate_anomaly_and_analyze_batch():
    events = [Event(timestamp=NOW + timedelta(seconds=index), event_type="request") for index in range(11)]
    at_threshold = [Event(timestamp=NOW + timedelta(seconds=index), event_type="request") for index in range(10)]
    assert detect_rate_anomaly(at_threshold, baseline_hourly=1.0) == []
    anomaly = detect_rate_anomaly(events, baseline_hourly=0.5)
    assert len(anomaly) == 1
    assert anomaly[0].rule_id == "R4"
    assert detect_rate_anomaly([], baseline_hourly=0.1) == []
    batch = _events("login_failed", 5, NOW) + [
        Event(timestamp=NOW, event_type="login_success", user="alice", source_ip="203.0.113.10", country="MA"),
        Event(timestamp=NOW + timedelta(minutes=10), event_type="login_success", user="alice", source_ip="203.0.113.20", country="FR"),
    ]
    rules = {item.rule_id for item in analyze_batch(batch)}
    assert {"R1", "R2"}.issubset(rules)


# ----------------------------------------------------------------------- exporters


def test_csv_export_neutralises_formulas():
    assert sanitize_csv_value("=SUM(A1)") == "'=SUM(A1)"
    assert sanitize_csv_value("+cmd") == "'+cmd"
    assert sanitize_csv_value("-1") == "'-1"
    assert sanitize_csv_value("@x") == "'@x"
    assert sanitize_csv_value(None) == ""
    assert sanitize_csv_value("safe") == "safe"
    output = "".join(iter_csv([{"a": "=1+1", "b": "ok"}], ["a", "b"]))
    assert output.startswith("a,b\n")
    assert "'=1+1" in output
    buffer = io.StringIO(output)
    assert len(buffer.readlines()) == 2


# ------------------------------------------------------------------------ security


def test_password_policy_and_hashing():
    assert validate_password("A-very-long-unique-passphrase-2026!") == "A-very-long-unique-passphrase-2026!"
    with pytest.raises(ValueError):
        validate_password("short")
    with pytest.raises(ValueError):
        validate_password("password1234")  # in top-10k / too common
    with pytest.raises(ValueError):
        validate_password("aaaaAAAAAAAAAAAA")
    with pytest.raises(ValueError):
        validate_password("x" * 129)
    with pytest.raises(ValueError):
        validate_password("MyEmailLocalPart#2026", "emaillocalpart@example.com")
    hashed = hash_password("Correct#HorseBattery2026")
    assert hashed.startswith("$argon2id$")
    assert verify_password("Correct#HorseBattery2026", hashed) is True
    assert verify_password("wrong", hashed) is False
    assert verify_password("anything", None) is False
    assert verify_password("anything", "not-a-hash") is False


def test_jwt_access_and_mfa_tokens():
    secret = "unit-test-secret-0123456789abcdef0123456789abcdef"
    now = datetime.now(UTC)
    token, jti = create_access_token("user-1", "analyst", secret, 15, now=now)
    payload = decode_token(token, secret, "access")
    assert payload["sub"] == "user-1" and payload["role"] == "analyst" and payload["jti"] == jti
    with pytest.raises(jwt.InvalidTokenError):
        decode_token(token, secret, "mfa")
    with pytest.raises(jwt.InvalidTokenError):
        decode_token(token, "other-secret-0123456789abcdef0123456789abcdef", "access")
    mfa = create_mfa_token("user-1", secret, 300)
    assert decode_token(mfa, secret, "mfa")["sub"] == "user-1"
    expired, _ = create_access_token("user-1", "viewer", secret, 15, now=now - timedelta(hours=2))
    with pytest.raises(jwt.ExpiredSignatureError):
        decode_token(expired, secret, "access")


def test_refresh_tokens_backup_codes_totp_and_api_keys():
    raw, hashed = generate_refresh_token()
    assert raw != hashed and hashed == hash_refresh_token(raw) and len(hashed) == 64
    secret = generate_totp_secret()
    code = pyotp.TOTP(secret).now()
    assert verify_totp(secret, code) is True
    assert verify_totp(secret, "000000") is False
    assert verify_totp(None, code) is False
    assert verify_totp(secret, "abc") is False
    codes = generate_backup_codes(10)
    assert len(codes) == 10 and len(set(codes)) == 10
    hashes = hash_backup_codes(codes)
    matched, remaining = consume_backup_code(codes[0], hashes)
    assert matched is True and len(remaining) == 9
    matched_again, _ = consume_backup_code(codes[0], remaining)
    assert matched_again is False
    matched_bad, _ = consume_backup_code("bad", hashes)
    assert matched_bad is False
    raw_key, key_hash, prefix = random_api_key()
    assert raw_key.startswith("so_") and key_hash == hashlib.sha256(raw_key.encode()).hexdigest()
    assert raw_key.startswith(prefix) and len(prefix) == 10


def test_audit_chain_roundtrip_and_tamper_detection():
    async def scenario():
        engine = create_async_engine("sqlite+aiosqlite:///:memory:")
        async with engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        factory = async_sessionmaker(engine, expire_on_commit=False)
        async with factory() as session:
            first = await append_audit(
                session, None, action="asset.create", entity_type="asset", entity_id="a1",
                diff={"b": 1, "a": 2}, ip="127.0.0.1", created_at=NOW,
            )
            second = await append_audit(
                session, None, action="asset.update", entity_type="asset", entity_id="a1",
                diff={"a": 3}, ip="127.0.0.1", created_at=NOW + timedelta(seconds=1),
            )
            await session.commit()
            assert bytes(first.prev_hash) == GENESIS_HASH
            assert bytes(second.prev_hash) == bytes(first.entry_hash)
            payload = canonical_json(
                {
                    "actor_id": None, "actor_email": None, "action": "asset.create",
                    "entity_type": "asset", "entity_id": "a1", "diff": {"a": 2, "b": 1},
                    "ip": "127.0.0.1", "created_at": "2026-12-23T10:00:00.000000+00:00",
                }
            )
            assert bytes(first.entry_hash) == compute_entry_hash(GENESIS_HASH, payload)
            result = await verify_chain(session)
            assert result["valid"] is True and result["checked"] == 2

            row = (await session.execute(select(AuditEvent).where(AuditEvent.id == first.id))).scalar_one()
            row.diff = {"a": 999}
            await session.commit()
            broken = await verify_chain(session)
            assert broken["valid"] is False and broken["first_broken_id"] == first.id
        await engine.dispose()

    asyncio.run(scenario())
