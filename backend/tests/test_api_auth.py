"""Integration tests: auth, MFA, refresh rotation, RBAC, users and security headers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pyotp
from fastapi.testclient import TestClient

from app.main import create_app
from app.security import create_access_token

from .conftest import (
    ADMIN_EMAIL,
    ADMIN_PASSWORD,
    ANALYST_EMAIL,
    ANALYST_PASSWORD,
    bearer,
    bootstrap_admin,
    create_asset,
    create_team,
    make_settings,
)


def test_health_and_security_headers(client: TestClient):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"
    assert response.headers["referrer-policy"] == "no-referrer"
    api_health = client.get("/api/v1/health")
    assert api_health.status_code == 200
    assert api_health.headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"
    assert api_health.headers["cache-control"] == "no-store"
    assert client.get("/openapi.json").status_code == 200


def test_bootstrap_once_and_user_admin(client: TestClient):
    tokens = bootstrap_admin(client)
    assert tokens["user"]["role"] == "admin"
    second = client.post(
        "/api/v1/auth/bootstrap",
        json={"email": "other@example.com", "full_name": "X", "password": "Bootstrap#Second2026!"},
    )
    assert second.status_code == 403
    headers = bearer(tokens["access_token"])
    created = client.post(
        "/api/v1/users",
        headers=headers,
        json={"email": ANALYST_EMAIL, "full_name": "Analyst", "password": ANALYST_PASSWORD, "role": "analyst"},
    )
    assert created.status_code == 201
    assert created.json()["role"] == "analyst"
    duplicate = client.post(
        "/api/v1/users",
        headers=headers,
        json={"email": ANALYST_EMAIL, "full_name": "Analyst", "password": ANALYST_PASSWORD, "role": "analyst"},
    )
    assert duplicate.status_code == 409
    weak = client.post(
        "/api/v1/users",
        headers=headers,
        json={"email": "weak@example.com", "password": "password1234", "role": "viewer"},
    )
    assert weak.status_code == 422
    listed = client.get("/api/v1/users?search=analyst", headers=headers)
    assert listed.status_code == 200 and listed.json()["total"] == 1
    user_id = created.json()["id"]
    assert client.get(f"/api/v1/users/{user_id}", headers=headers).status_code == 200
    assert client.get("/api/v1/users/missing", headers=headers).status_code == 404
    updated = client.patch(f"/api/v1/users/{user_id}", headers=headers, json={"full_name": "Updated", "is_active": False})
    assert updated.status_code == 200 and updated.json()["is_active"] is False
    # Self-protection rules.
    admin_id = tokens["user"]["id"]
    assert client.patch(f"/api/v1/users/{admin_id}", headers=headers, json={"is_active": False}).status_code == 422
    assert client.patch(f"/api/v1/users/{admin_id}", headers=headers, json={"role": "viewer"}).status_code == 422
    assert client.patch("/api/v1/users/missing", headers=headers, json={"full_name": "X"}).status_code == 404


def test_login_validation_and_me(client: TestClient):
    bootstrap_admin(client)
    bad = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": "wrong-password"})
    assert bad.status_code == 401
    assert bad.json()["detail"] == "invalid credentials"
    ok = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert ok.status_code == 200
    payload = ok.json()
    assert payload["token_type"] == "bearer"
    assert payload["expires_in"] == 15 * 60
    me = client.get("/api/v1/auth/me", headers=bearer(payload["access_token"]))
    assert me.status_code == 200 and me.json()["email"] == ADMIN_EMAIL
    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.get("/api/v1/auth/me", headers=bearer("garbage")).status_code == 401
    # OAuth2 password-form compatibility endpoint.
    form = client.post(
        "/api/v1/auth/token",
        data={"username": ADMIN_EMAIL, "password": ADMIN_PASSWORD},
    )
    assert form.status_code == 200 and "access_token" in form.json()


def test_expired_access_token_rejected(client: TestClient, settings):
    bootstrap_admin(client)
    expired, _ = create_access_token(
        "some-id", "admin", settings.jwt_secret, 15, now=datetime.now(UTC) - timedelta(hours=2)
    )
    response = client.get("/api/v1/auth/me", headers=bearer(expired))
    assert response.status_code == 401
    assert response.json()["detail"] == "access token expired"


def test_refresh_rotation_and_reuse_detection(client: TestClient):
    bootstrap_admin(client)
    first = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}).json()
    rotated = client.post("/api/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert rotated.status_code == 200
    second = rotated.json()
    assert second["refresh_token"] != first["refresh_token"]
    sessions = client.get("/api/v1/auth/sessions", headers=bearer(second["access_token"]))
    assert sessions.status_code == 200
    # The bootstrap login session and the newly rotated session are active; the old one is gone.
    assert len(sessions.json()) == 2
    assert sum(1 for item in sessions.json() if item["current"]) == 1

    reuse = client.post("/api/v1/auth/refresh", json={"refresh_token": first["refresh_token"]})
    assert reuse.status_code == 401
    assert "reuse detected" in reuse.json()["detail"]
    after = client.post("/api/v1/auth/refresh", json={"refresh_token": second["refresh_token"]})
    assert after.status_code == 401
    sessions_after = client.get("/api/v1/auth/sessions", headers=bearer(second["access_token"]))
    assert sessions_after.status_code == 200 and sessions_after.json() == []
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": "x" * 40}).status_code == 401


def test_logout_and_logout_all(client: TestClient):
    bootstrap_admin(client)
    login = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}).json()
    headers = bearer(login["access_token"])
    logout = client.post(
        "/api/v1/auth/logout", headers=headers, json={"refresh_token": login["refresh_token"]}
    )
    assert logout.status_code == 200 and logout.json()["sessions_revoked"] == 1
    assert client.post("/api/v1/auth/refresh", json={"refresh_token": login["refresh_token"]}).status_code == 401
    login2 = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}).json()
    headers2 = bearer(login2["access_token"])
    logout_all = client.post("/api/v1/auth/logout-all", headers=headers2)
    assert logout_all.status_code == 200 and logout_all.json()["sessions_revoked"] == 1
    login3 = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}).json()
    # Logout without a refresh token defaults to revoking active sessions.
    res = client.post("/api/v1/auth/logout", headers=bearer(login3["access_token"]), json={})
    assert res.status_code == 200 and res.json()["sessions_revoked"] == 1


def test_mfa_enrollment_totp_backup_codes_and_disable(client: TestClient):
    tokens = bootstrap_admin(client)
    headers = bearer(tokens["access_token"])
    enroll = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enroll.status_code == 200
    body = enroll.json()
    assert body["provisioning_uri"].startswith("otpauth://totp/")
    secret = body["secret"]
    bad_confirm = client.post("/api/v1/auth/mfa/confirm", headers=headers, json={"code": "000000"})
    assert bad_confirm.status_code == 400
    code = pyotp.TOTP(secret).now()
    confirm = client.post("/api/v1/auth/mfa/confirm", headers=headers, json={"code": code})
    assert confirm.status_code == 200
    backup_codes = confirm.json()["backup_codes"]
    assert len(backup_codes) == 10
    assert client.post("/api/v1/auth/mfa/confirm", headers=headers, json={"code": code}).status_code == 422

    password_login = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert password_login.status_code == 200
    challenge = password_login.json()
    assert challenge["mfa_required"] is True and challenge["mfa_token"]
    bad_mfa = client.post(
        "/api/v1/auth/mfa/verify", json={"mfa_token": challenge["mfa_token"], "code": "000000"}
    )
    assert bad_mfa.status_code == 401
    good_mfa = client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_token": challenge["mfa_token"], "code": pyotp.TOTP(secret).now()},
    )
    assert good_mfa.status_code == 200 and good_mfa.json()["user"]["totp_enabled"] is True
    # Backup code works exactly once.
    challenge2 = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}).json()
    backup = client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_token": challenge2["mfa_token"], "code": backup_codes[0]},
    )
    assert backup.status_code == 200
    challenge3 = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD}).json()
    again = client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_token": challenge3["mfa_token"], "code": backup_codes[0]},
    )
    assert again.status_code == 401
    # OAuth2 form endpoint refuses MFA-enabled accounts.
    form = client.post("/api/v1/auth/token", data={"username": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert form.status_code == 401
    # Invalid challenge token and wrong password disable.
    assert client.post("/api/v1/auth/mfa/verify", json={"mfa_token": "x" * 20, "code": "123456"}).status_code == 401
    access = good_mfa.json()["access_token"]
    assert client.post(
        "/api/v1/auth/mfa/disable", headers=bearer(access), json={"password": "wrong-password"}
    ).status_code == 401
    disabled = client.post(
        "/api/v1/auth/mfa/disable", headers=bearer(access), json={"password": ADMIN_PASSWORD}
    )
    assert disabled.status_code == 200 and disabled.json()["totp_enabled"] is False
    after_disable = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
    assert after_disable.status_code == 200 and "access_token" in after_disable.json()


def test_rbac_matrix(client: TestClient):
    team = create_team(client)
    admin_h, analyst_h, viewer_h = (
        team["admin"]["headers"], team["analyst"]["headers"], team["viewer"]["headers"]
    )
    asset = create_asset(client, analyst_h)
    assert client.get("/api/v1/assets", headers=viewer_h).status_code == 200
    assert client.get("/api/v1/users", headers=analyst_h).status_code == 403
    assert client.get("/api/v1/users", headers=viewer_h).status_code == 403
    assert client.get("/api/v1/audit", headers=analyst_h).status_code == 403
    assert client.get("/api/v1/audit", headers=admin_h).status_code == 200
    assert client.post("/api/v1/assets", headers=viewer_h, json={"hostname": "x", "ip": "10.0.0.9"}).status_code == 403
    assert client.delete(f"/api/v1/assets/{asset['id']}", headers=viewer_h).status_code == 403
    finding = client.post(
        "/api/v1/findings",
        headers=analyst_h,
        json={"asset_id": asset["id"], "title": "Test finding", "cvss_score": 5.0},
    )
    assert finding.status_code == 201
    assert client.patch(
        f"/api/v1/findings/{finding.json()['id']}/state", headers=viewer_h, json={"state": "triaged"}
    ).status_code == 403
    assert client.delete(f"/api/v1/findings/{finding.json()['id']}", headers=analyst_h).status_code == 403
    assert client.delete(f"/api/v1/findings/{finding.json()['id']}", headers=admin_h).status_code == 204
    assert client.get("/api/v1/stats/summary", headers=viewer_h).status_code == 200
    # Analyst cannot manage users; admin can.
    assert client.post(
        "/api/v1/users", headers=analyst_h,
        json={"email": "nope@example.com", "password": "Strong#Passw0rd!2026", "role": "viewer"},
    ).status_code == 403


def test_login_rate_limit_returns_429_with_retry_after():
    settings = make_settings(login_rate_limit_per_min=5, login_rate_limit_per_hour=15)
    app = create_app(settings)
    with TestClient(app) as client:
        bootstrap_admin(client)
        client.portal.call(app.state.limiter.clear)
        statuses = []
        for _ in range(6):
            response = client.post(
                "/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": "definitely-wrong"}
            )
            statuses.append(response.status_code)
        assert statuses[:5] == [401] * 5
        assert statuses[5] == 429
        assert int(response.headers["retry-after"]) >= 1
        assert "too many login attempts" in response.json()["detail"]


def test_strict_schemas_reject_unknown_fields(client: TestClient):
    tokens = bootstrap_admin(client)
    response = client.post(
        "/api/v1/assets",
        headers=bearer(tokens["access_token"]),
        json={"hostname": "x", "ip": "10.0.0.5", "unexpected": "field"},
    )
    assert response.status_code == 422
