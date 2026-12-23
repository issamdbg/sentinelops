"""Security regression: presenting a rotated refresh token revokes the whole family."""

from __future__ import annotations

from fastapi.testclient import TestClient

from .conftest import ADMIN_EMAIL, ADMIN_PASSWORD, bearer, bootstrap_admin


def test_refresh_reuse_revokes_family(client: TestClient):
    tokens = bootstrap_admin(client)
    admin_h = bearer(tokens["access_token"])
    family_a = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}).json()
    family_b = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}).json()

    rotated = client.post("/api/v1/auth/refresh", json={"refresh_token": family_a["refresh_token"]})
    assert rotated.status_code == 200
    family_a2 = rotated.json()

    stolen = client.post("/api/v1/auth/refresh", json={"refresh_token": family_a["refresh_token"]})
    assert stolen.status_code == 401
    assert "all sessions revoked" in stolen.json()["detail"]

    # Both the rotated token from the compromised family and the unrelated session are dead.
    for token in (family_a2["refresh_token"], family_b["refresh_token"]):
        rejected = client.post("/api/v1/auth/refresh", json={"refresh_token": token})
        assert rejected.status_code == 401
    sessions = client.get("/api/v1/auth/sessions", headers=bearer(family_a2["access_token"]))
    assert sessions.status_code == 200 and sessions.json() == []

    audit = client.get("/api/v1/audit?action=auth.refresh_reuse_detected", headers=admin_h)
    assert audit.status_code == 200 and audit.json()["total"] >= 1
    events = audit.json()["items"]
    assert any(event["diff"]["sessions_revoked"] >= 2 for event in events)
    verify = client.get("/api/v1/audit/verify", headers=admin_h)
    assert verify.json()["valid"] is True
