"""Security regression: the viewer role cannot call any mutating endpoint."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from .conftest import create_asset, create_team


@pytest.fixture
def seeded(client: TestClient) -> dict:
    team = create_team(client)
    analyst_h = team["analyst"]["headers"]
    asset = create_asset(client, analyst_h, hostname="api-prod-01")
    finding = client.post(
        "/api/v1/findings",
        headers=analyst_h,
        json={"asset_id": asset["id"], "title": "Seeded finding", "cvss_score": 7.5},
    ).json()
    # Create an alert for the acknowledge endpoint via a failed-login batch.
    key = client.post(f"/api/v1/assets/{asset['id']}/api-key", headers=analyst_h).json()["api_key"]
    now = "2026-12-23T10:00:00Z"
    client.post(
        "/api/v1/logs/batch",
        headers={"X-Asset-Key": key},
        json={
            "events": [
                {"timestamp": now, "event_type": "login_failed", "source_ip": "203.0.113.10", "message": "fail"}
                for _ in range(5)
            ]
        },
    )
    alert = client.get("/api/v1/alerts", headers=team["viewer"]["headers"]).json()["items"][0]
    team.update({"asset": asset, "finding": finding, "alert": alert})
    return team


def test_viewer_cannot_mutate(client: TestClient, seeded: dict):
    viewer_h = seeded["viewer"]["headers"]
    asset_id = seeded["asset"]["id"]
    finding_id = seeded["finding"]["id"]
    alert_id = seeded["alert"]["id"]
    admin_id = seeded["admin"]["user"]["id"]
    generic_scan = {"findings": [{"title": "x", "asset_hostname": "api-prod-01", "cvss": 5.0}]}
    cases = [
        ("POST", "/api/v1/assets", {"hostname": "new-host", "ip": "10.0.0.44"}),
        ("PATCH", f"/api/v1/assets/{asset_id}", {"os": "Other"}),
        ("DELETE", f"/api/v1/assets/{asset_id}", None),
        ("POST", f"/api/v1/assets/{asset_id}/api-key", None),
        ("DELETE", f"/api/v1/assets/{asset_id}/api-key", None),
        ("POST", "/api/v1/findings", {"asset_id": asset_id, "title": "new", "cvss_score": 3.0}),
        ("PATCH", f"/api/v1/findings/{finding_id}/state", {"state": "triaged"}),
        ("DELETE", f"/api/v1/findings/{finding_id}", None),
        ("POST", "/api/v1/imports/trivy", {"ArtifactName": "api-prod-01", "Results": []}),
        ("POST", "/api/v1/imports/zap", {"site": []}),
        ("POST", "/api/v1/imports/generic", generic_scan),
        ("POST", f"/api/v1/alerts/{alert_id}/acknowledge", None),
        ("POST", "/api/v1/users", {"email": "new@example.com", "password": "Strong#NewUser2026", "role": "viewer"}),
        ("PATCH", f"/api/v1/users/{admin_id}", {"full_name": "Hacked"}),
    ]
    for method, path, payload in cases:
        response = client.request(method, path, headers=viewer_h, json=payload)
        assert response.status_code == 403, f"{method} {path} -> {response.status_code}: {response.text}"

    # Read-only endpoints remain available to viewers.
    assert client.get("/api/v1/assets", headers=viewer_h).status_code == 200
    assert client.get("/api/v1/findings", headers=viewer_h).status_code == 200
    assert client.get("/api/v1/alerts", headers=viewer_h).status_code == 200
    assert client.get("/api/v1/stats/summary", headers=viewer_h).status_code == 200
    assert client.get("/api/v1/audit", headers=viewer_h).status_code == 403
