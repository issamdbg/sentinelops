"""Integration tests: assets, findings, imports, logs/alerts, stats, audit and WebSocket."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from .conftest import create_asset, create_team


def _parse(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _create_finding(client: TestClient, headers: dict, asset_id: str, **overrides) -> dict:
    payload = {
        "asset_id": asset_id,
        "title": "SQL Injection in /api/v1/search",
        "description": "Boolean-based SQL injection allowing data extraction.",
        "cve_id": "CVE-2026-12345",
        "cwe_ids": ["CWE-89"],
        "cvss_score": 9.1,
        "cvss_vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "path": "/api/v1/search",
    }
    payload.update(overrides)
    response = client.post("/api/v1/findings", headers=headers, json=payload)
    assert response.status_code == 201, response.text
    return response.json()


def test_assets_crud_filters_soft_delete_and_api_keys(client: TestClient):
    team = create_team(client)
    analyst_h, viewer_h = team["analyst"]["headers"], team["viewer"]["headers"]
    first = create_asset(client, analyst_h, hostname="api-prod-01", ip="10.20.1.10")
    assert first["hostname"] == "api-prod-01" and first["criticality"] == "high"
    assert first["open_findings"] == 0 and first["api_key_prefix"] is None
    second = create_asset(client, analyst_h, hostname="Web-Prod-01", ip="192.168.10.20", tags=["prod", "web"])
    assert second["hostname"] == "web-prod-01"

    listed = client.get("/api/v1/assets?search=api&criticality=high", headers=viewer_h)
    assert listed.status_code == 200 and listed.json()["total"] == 1
    tagged = client.get("/api/v1/assets?tag=API", headers=viewer_h)
    assert tagged.json()["total"] == 1
    paged = client.get("/api/v1/assets?page=1&page_size=1", headers=viewer_h)
    assert paged.status_code == 200 and len(paged.json()["items"]) == 1
    assert paged.json()["pages"] == 2
    assert 'rel="next"' in paged.headers["link"]
    assert client.get("/api/v1/assets?tag=nomatch", headers=viewer_h).json()["total"] == 0
    options = client.get("/api/v1/assets/options", headers=viewer_h)
    assert options.status_code == 200 and len(options.json()["assets"]) == 2

    updated = client.patch(
        f"/api/v1/assets/{first['id']}",
        headers=analyst_h,
        json={"os": "Debian 13", "tags": ["prod", "edge", "prod"], "owner_id": team["admin"]["user"]["id"]},
    )
    assert updated.status_code == 200
    assert updated.json()["os"] == "Debian 13" and updated.json()["tags"] == ["prod", "edge"]
    assert client.patch(
        f"/api/v1/assets/{first['id']}", headers=analyst_h, json={"owner_id": "missing-owner"}
    ).status_code == 422
    assert client.get("/api/v1/assets/missing", headers=viewer_h).status_code == 404
    assert client.patch("/api/v1/assets/missing", headers=analyst_h, json={"os": "x"}).status_code == 404

    rotated = client.post(f"/api/v1/assets/{first['id']}/api-key", headers=analyst_h)
    assert rotated.status_code == 200
    key = rotated.json()["api_key"]
    assert key.startswith("so_") and rotated.json()["prefix"] == key[:10]
    detail = client.get(f"/api/v1/assets/{first['id']}", headers=viewer_h)
    assert detail.json()["api_key_prefix"] == key[:10]
    assert "api_key" not in detail.json()
    assert client.delete(f"/api/v1/assets/{first['id']}/api-key", headers=analyst_h).status_code == 204
    assert client.get(f"/api/v1/assets/{first['id']}", headers=viewer_h).json()["api_key_prefix"] is None

    deleted = client.delete(f"/api/v1/assets/{second['id']}", headers=analyst_h)
    assert deleted.status_code == 204
    assert client.get(f"/api/v1/assets/{second['id']}", headers=viewer_h).status_code == 404
    assert client.get("/api/v1/assets", headers=viewer_h).json()["total"] == 1
    assert client.get("/api/v1/assets?include_deleted=true", headers=viewer_h).json()["total"] == 2
    assert client.delete(f"/api/v1/assets/{second['id']}", headers=analyst_h).status_code == 404


def test_findings_lifecycle_filters_export_and_transitions(client: TestClient):
    team = create_team(client)
    analyst_h, viewer_h = team["analyst"]["headers"], team["viewer"]["headers"]
    asset = create_asset(client, analyst_h, hostname="api-prod-01")
    finding = _create_finding(client, analyst_h, asset["id"])
    assert finding["severity"] == "critical"
    assert finding["owasp_category"] == "A05"
    assert finding["state"] == "open"
    assert finding["asset_hostname"] == "api-prod-01"
    due = _parse(finding["sla_due_at"]) - _parse(finding["first_seen"])
    assert due == timedelta(days=7)
    assert finding["is_overdue"] is False

    duplicate = client.post(
        "/api/v1/findings",
        headers=analyst_h,
        json={
            "asset_id": asset["id"], "title": finding["title"], "cve_id": finding["cve_id"],
            "path": finding["path"], "cvss_score": 9.1,
        },
    )
    assert duplicate.status_code == 409
    # Title text drives OWASP mapping when no CWE is supplied; explicit category wins.
    xss = _create_finding(
        client, analyst_h, asset["id"], title="Reflected cross site scripting", cve_id="CVE-2026-22014",
        cwe_ids=[], cvss_score=6.1, path="/profile",
    )
    assert xss["severity"] == "medium" and xss["owasp_category"] == "A05"
    explicit = _create_finding(
        client, analyst_h, asset["id"], title="=HYPERLINK(\"http://evil\")", cve_id=None, cwe_ids=[],
        cvss_score=2.0, path="/csv", owasp_category="A02",
    )
    assert explicit["severity"] == "low" and explicit["owasp_category"] == "A02"
    assert client.post(
        "/api/v1/findings", headers=analyst_h,
        json={"asset_id": "missing", "title": "x"},
    ).status_code == 422
    assert client.post(
        "/api/v1/findings", headers=analyst_h,
        json={"asset_id": asset["id"], "title": "bad cve", "cve_id": "nope"},
    ).status_code == 422

    listed = client.get("/api/v1/findings?severity=critical&state=open", headers=viewer_h)
    assert listed.status_code == 200 and listed.json()["total"] == 1
    assert client.get("/api/v1/findings?owasp=A02", headers=viewer_h).json()["total"] == 1
    assert client.get("/api/v1/findings?search=HYPERLINK", headers=viewer_h).json()["total"] == 1
    assert client.get(f"/api/v1/findings?asset_id={asset['id']}&sort=cvss", headers=viewer_h).json()["total"] == 3
    assert client.get("/api/v1/findings?sort=oldest&page=1&page_size=2", headers=viewer_h).json()["pages"] == 2
    assert client.get("/api/v1/findings?overdue=true", headers=viewer_h).json()["total"] == 0
    assert client.get(f"/api/v1/findings/{finding['id']}", headers=viewer_h).status_code == 200
    assert client.get("/api/v1/findings/missing", headers=viewer_h).status_code == 404
    assert client.get(f"/api/v1/findings?asset_id={asset['id']}&sort=sla", headers=viewer_h).status_code == 200
    assert client.get(f"/api/v1/findings?asset_id={asset['id']}&sort=newest", headers=viewer_h).status_code == 200

    # CSV export (both route aliases) and formula-injection neutralisation.
    export = client.get("/api/v1/findings/export.csv?owasp=A02", headers=viewer_h)
    assert export.status_code == 200
    assert "attachment" in export.headers["content-disposition"]
    assert "'=HYPERLINK" in export.text
    assert client.get("/api/v1/findings/export", headers=viewer_h).status_code == 200

    # State machine.
    path = f"/api/v1/findings/{finding['id']}/state"
    assert client.patch(path, headers=analyst_h, json={"state": "open"}).status_code == 422
    triaged = client.patch(path, headers=analyst_h, json={"state": "triaged"})
    assert triaged.status_code == 200 and triaged.json()["state"] == "triaged"
    progressed = client.patch(path, headers=analyst_h, json={"state": "in_progress"})
    assert progressed.status_code == 200
    mitigated = client.patch(path, headers=analyst_h, json={"state": "mitigated"})
    assert mitigated.status_code == 200 and mitigated.json()["mitigated_at"] is not None
    reopened = client.patch(path, headers=analyst_h, json={"state": "open"})
    assert reopened.status_code == 200 and reopened.json()["mitigated_at"] is None
    assert client.patch("/api/v1/findings/missing/state", headers=analyst_h, json={"state": "triaged"}).status_code == 404
    assert client.patch(path, headers=analyst_h, json={"state": "bogus"}).status_code == 422


def test_importers_dedup_sla_and_errors(client: TestClient):
    team = create_team(client)
    analyst_h, viewer_h = team["analyst"]["headers"], team["viewer"]["headers"]
    asset = create_asset(client, analyst_h, hostname="api-prod-01")

    generic = {
        "scan_date": "2026-11-10",
        "findings": [
            {
                "title": "SQL Injection in /api/v1/search", "cve": "CVE-2026-12345", "cvss": 9.1,
                "asset_hostname": "api-prod-01", "path": "/api/v1/search",
                "description": "Boolean-based SQLi", "cwe": ["CWE-89"],
            }
        ],
    }
    first = client.post("/api/v1/imports/generic", headers=analyst_h, json=generic)
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["created"] == 1 and body["updated"] == 0 and body["total_processed"] == 1
    imported = body["findings"][0]
    assert imported["severity"] == "critical" and imported["owasp_category"] == "A05"
    assert _parse(imported["sla_due_at"]) - _parse(imported["first_seen"]) == timedelta(days=7)

    generic["scan_date"] = "2026-11-12"
    second = client.post("/api/v1/imports/generic", headers=analyst_h, json=generic)
    assert second.status_code == 200
    assert second.json()["created"] == 0 and second.json()["updated"] == 1
    assert second.json()["findings"][0]["id"] == imported["id"]
    assert _parse(second.json()["findings"][0]["last_seen"]) == datetime(2026, 11, 12, tzinfo=UTC)
    assert client.get(f"/api/v1/findings?asset_id={asset['id']}", headers=viewer_h).json()["total"] == 1

    trivy = {
        "ArtifactName": "api-prod-01",
        "CreatedAt": "2026-12-01T10:00:00Z",
        "Results": [
            {
                "Target": "app/package-lock.json",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-50001", "Title": "OpenSSL flaw",
                        "Description": "Memory issue", "Severity": "HIGH", "CweIDs": ["CWE-1104"],
                        "CVSS": {"nvd": {"V3Score": 7.4, "V3Vector": "CVSS:3.1/AV:N"}},
                    }
                ],
            }
        ],
    }
    trivy_res = client.post("/api/v1/imports/trivy", headers=analyst_h, json=trivy)
    assert trivy_res.status_code == 200
    assert trivy_res.json()["created"] == 1
    assert trivy_res.json()["findings"][0]["cve_id"] == "CVE-2026-50001"
    assert trivy_res.json()["findings"][0]["owasp_category"] == "A03"
    assert trivy_res.json()["findings"][0]["scanner"] == "trivy"
    trivy_again = client.post("/api/v1/imports/trivy", headers=analyst_h, json=trivy)
    assert trivy_again.json()["created"] == 0 and trivy_again.json()["updated"] == 1

    zap = {
        "site": [
            {
                "@name": "http://api-prod-01:8080",
                "alerts": [
                    {
                        "alert": "Missing Anti-clickjacking Header", "riskcode": "2", "cweid": "1021",
                        "desc": "No X-Frame-Options", "instances": [{"uri": "http://api-prod-01/"}],
                    }
                ],
            }
        ]
    }
    zap_res = client.post("/api/v1/imports/zap", headers=analyst_h, json=zap)
    assert zap_res.status_code == 200 and zap_res.json()["created"] == 1
    assert zap_res.json()["findings"][0]["owasp_category"] == "A02"

    assert client.get(f"/api/v1/findings?asset_id={asset['id']}", headers=viewer_h).json()["total"] == 3
    bad_asset = {
        "findings": [{"title": "x", "asset_hostname": "unknown-host", "cvss": 5.0}],
    }
    assert client.post("/api/v1/imports/generic", headers=analyst_h, json=bad_asset).status_code == 422
    malformed = client.post(
        "/api/v1/imports/generic",
        headers={**analyst_h, "Content-Type": "application/json"},
        content="{not valid json",
    )
    assert malformed.status_code == 422
    assert client.post("/api/v1/imports/trivy", headers=analyst_h, json={"ArtifactName": "x", "Results": []}).status_code == 422
    assert client.post("/api/v1/imports/zap", headers=analyst_h, json={}).status_code == 422
    assert client.post("/api/v1/imports/unknown", headers=analyst_h, json={}).status_code == 404
    assert client.post("/api/v1/imports/generic", headers=viewer_h, json=generic).status_code == 403


def test_log_ingestion_all_rules_dedup_ack_and_audit(client: TestClient):
    team = create_team(client)
    admin_h, analyst_h, viewer_h = (
        team["admin"]["headers"], team["analyst"]["headers"], team["viewer"]["headers"]
    )
    asset = create_asset(client, analyst_h, hostname="api-prod-01")
    key = client.post(f"/api/v1/assets/{asset['id']}/api-key", headers=analyst_h).json()["api_key"]
    auth_headers = {"X-Asset-Key": key}

    now = datetime.now(UTC).replace(minute=15, second=0, microsecond=0)
    events = []
    # R1: 5 failed logins from one IP within 5 minutes.
    for index in range(5):
        events.append(
            {
                "timestamp": (now - timedelta(hours=3, seconds=index * 20)).isoformat(),
                "level": "warning", "message": "login failed", "user": "alice",
                "source_ip": "203.0.113.10", "country": "MA", "event_type": "login_failed",
            }
        )
    # R2: same user, two countries within an hour.
    events.extend(
        [
            {
                "timestamp": (now - timedelta(hours=5)).isoformat(), "message": "login ok",
                "user": "alice", "source_ip": "203.0.113.40", "country": "MA", "event_type": "login_success",
            },
            {
                "timestamp": (now - timedelta(hours=5) + timedelta(minutes=20)).isoformat(),
                "message": "login ok", "user": "alice", "source_ip": "203.0.113.41",
                "country": "FR", "event_type": "login_success",
            },
        ]
    )
    # R3: off-hours (Sunday night UTC) permission change.
    events.append(
        {
            "timestamp": "2026-12-20T23:15:00Z", "message": "role updated", "user": "bob",
            "source_ip": "10.0.0.9", "event_type": "permission_change",
        }
    )
    # R4: 11 requests in one hour against an empty baseline (threshold 10).
    for index in range(11):
        events.append(
            {
                "timestamp": (now - timedelta(hours=8) + timedelta(seconds=index * 5)).isoformat(),
                "level": "info", "message": f"GET /health {index}", "event_type": "request",
            }
        )

    response = client.post("/api/v1/logs/batch", headers=auth_headers, json={"events": events})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["accepted"] == 19
    assert body["alerts_created"] == 4 and body["alerts_updated"] == 0
    assert {alert["rule_id"] for alert in body["alerts"]} == {"R1", "R2", "R3", "R4"}

    replay = client.post("/api/v1/logs/batch", headers=auth_headers, json={"events": events})
    assert replay.status_code == 200
    assert replay.json()["alerts_created"] == 0 and replay.json()["alerts_updated"] == 4
    assert all(alert["count"] == 2 for alert in replay.json()["alerts"])

    alerts = client.get("/api/v1/alerts?rule_id=R1", headers=viewer_h)
    assert alerts.status_code == 200 and alerts.json()["total"] == 1
    alert_id = alerts.json()["items"][0]["id"]
    assert client.post(f"/api/v1/alerts/{alert_id}/acknowledge", headers=viewer_h).status_code == 403
    ack = client.post(f"/api/v1/alerts/{alert_id}/acknowledge", headers=analyst_h)
    assert ack.status_code == 200 and ack.json()["is_acknowledged"] is True
    # Idempotent re-acknowledge.
    assert client.post(f"/api/v1/alerts/{alert_id}/acknowledge", headers=analyst_h).status_code == 200
    assert client.post("/api/v1/alerts/missing/acknowledge", headers=analyst_h).status_code == 404
    assert client.get("/api/v1/alerts?acknowledged=true", headers=viewer_h).json()["total"] == 1
    assert client.get("/api/v1/alerts?hours=24", headers=viewer_h).status_code == 200
    assert client.get("/api/v1/alerts?severity=critical&asset_id=" + asset["id"], headers=viewer_h).status_code == 200
    alert_export = client.get("/api/v1/alerts/export.csv", headers=viewer_h)
    assert alert_export.status_code == 200 and "rule_id" in alert_export.text
    assert client.get("/api/v1/alerts/export", headers=viewer_h).status_code == 200

    logs = client.get(f"/api/v1/logs?asset_id={asset['id']}&event_type=login_failed", headers=viewer_h)
    assert logs.status_code == 200 and logs.json()["total"] == 10
    assert client.get("/api/v1/logs?search=login&level=warning", headers=viewer_h).status_code == 200
    assert client.get("/api/v1/logs?page=1&page_size=5", headers=viewer_h).status_code == 200

    # Invalid/missing asset key → 401 + audit event; no rows added.
    bad = client.post("/api/v1/logs/batch", headers={"X-Asset-Key": "so_invalid"}, json={"events": events[:1]})
    assert bad.status_code == 401
    missing = client.post("/api/v1/logs/batch", json={"events": events[:1]})
    assert missing.status_code == 401
    denied = client.get("/api/v1/audit?action=logs.ingest_denied", headers=admin_h)
    assert denied.status_code == 200 and denied.json()["total"] == 2
    ingested = client.get("/api/v1/audit?action=logs.ingest", headers=admin_h)
    assert ingested.json()["total"] == 2
    bad_ts = client.post(
        "/api/v1/logs/batch", headers=auth_headers,
        json={"events": [{"timestamp": "not-a-timestamp", "message": "x"}]},
    )
    assert bad_ts.status_code == 422


def test_stats_summary_and_audit_export(client: TestClient):
    team = create_team(client)
    admin_h, analyst_h, viewer_h = (
        team["admin"]["headers"], team["analyst"]["headers"], team["viewer"]["headers"]
    )
    asset = create_asset(client, analyst_h, hostname="api-prod-01")
    finding = _create_finding(client, analyst_h, asset["id"])
    path = f"/api/v1/findings/{finding['id']}/state"
    client.patch(path, headers=analyst_h, json={"state": "triaged"})
    client.patch(path, headers=analyst_h, json={"state": "in_progress"})
    client.patch(path, headers=analyst_h, json={"state": "mitigated"})
    _create_finding(
        client, analyst_h, asset["id"], title="Open high issue", cve_id="CVE-2026-77777",
        cwe_ids=["CWE-79"], cvss_score=8.0, path="/x",
    )
    stats = client.get("/api/v1/stats/summary", headers=viewer_h)
    assert stats.status_code == 200
    summary = stats.json()
    assert summary["total_assets"] == 1
    assert summary["total_findings"] == 2
    assert summary["open_findings"] == 1
    assert summary["open_by_severity"]["high"] == 1
    assert summary["mttr_hours"] is not None and summary["mttr_hours"] >= 0
    assert len(summary["findings_over_time"]) == 14
    assert summary["top_risk_assets"][0]["hostname"] == "api-prod-01"
    assert summary["owasp_distribution"][0]["count"] >= 1
    assert isinstance(summary["recent_alerts"], list)

    audit = client.get("/api/v1/audit?page=1&page_size=5", headers=admin_h)
    assert audit.status_code == 200 and audit.json()["total"] >= 4
    assert len(audit.json()["items"]) == 5
    item = audit.json()["items"][0]
    assert len(item["entry_hash"]) == 64 and len(item["prev_hash"]) == 64
    assert client.get(f"/api/v1/audit?entity_id={asset['id']}", headers=admin_h).json()["total"] >= 1
    assert client.get("/api/v1/audit?action=asset.create", headers=admin_h).json()["total"] == 1
    assert client.get("/api/v1/audit?search=analyst", headers=admin_h).json()["total"] >= 1
    verify = client.get("/api/v1/audit/verify", headers=admin_h)
    assert verify.status_code == 200 and verify.json()["valid"] is True
    export = client.get("/api/v1/audit/export.csv", headers=admin_h)
    assert export.status_code == 200 and "entry_hash" in export.text
    assert client.get("/api/v1/audit/export", headers=admin_h).status_code == 200


def test_alert_websocket_hello_ping_and_invalid_token(client: TestClient):
    team = create_team(client)
    token = team["viewer"]["tokens"]["access_token"]
    with client.websocket_connect(f"/api/v1/ws/alerts?token={token}") as websocket:
        hello = websocket.receive_json()
        assert hello["type"] == "hello"
        websocket.send_text("ping")
        assert websocket.receive_json()["type"] == "pong"
    try:
        with client.websocket_connect("/api/v1/ws/alerts?token=invalid"):
            raise AssertionError("invalid token should have been rejected")
    except WebSocketDisconnect as exc:
        assert exc.code == 1008
