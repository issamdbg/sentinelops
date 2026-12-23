"""Shared pytest fixtures for SentinelOps backend tests."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app

ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "Sentinel#Root2026!"
ANALYST_EMAIL = "analyst@example.com"
ANALYST_PASSWORD = "Sentinel#Triage2026!"
VIEWER_EMAIL = "viewer@example.com"
VIEWER_PASSWORD = "Sentinel#Guest2026!"


def make_settings(**overrides) -> Settings:
    defaults = dict(
        environment="test",
        database_url="sqlite+aiosqlite:///:memory:",
        redis_url="memory://",
        jwt_secret="unit-test-secret-0123456789abcdef0123456789abcdef",
        rate_limit_per_min=100_000,
        login_rate_limit_per_min=1_000,
        login_rate_limit_per_hour=1_000,
        asset_key_rate_limit_per_min=1_000,
        auto_create_tables=True,
        cors_origins="http://localhost:3000",
    )
    defaults.update(overrides)
    return Settings(**defaults)


@pytest.fixture
def settings() -> Settings:
    return make_settings()


@pytest.fixture
def app(settings: Settings):
    return create_app(settings)


@pytest.fixture
def client(app) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def bootstrap_admin(client: TestClient, email: str = ADMIN_EMAIL, password: str = ADMIN_PASSWORD) -> dict:
    response = client.post(
        "/api/v1/auth/bootstrap",
        json={"email": email, "full_name": "Test Admin", "password": password},
    )
    assert response.status_code == 201, response.text
    login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert login.status_code == 200, login.text
    return login.json()


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def create_team(client: TestClient) -> dict[str, dict]:
    """Bootstrap admin and create analyst + viewer accounts; return tokens and users."""
    admin_tokens = bootstrap_admin(client)
    admin_headers = bearer(admin_tokens["access_token"])
    analyst = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"email": ANALYST_EMAIL, "full_name": "Test Analyst", "password": ANALYST_PASSWORD, "role": "analyst"},
    )
    viewer = client.post(
        "/api/v1/users",
        headers=admin_headers,
        json={"email": VIEWER_EMAIL, "full_name": "Test Viewer", "password": VIEWER_PASSWORD, "role": "viewer"},
    )
    assert analyst.status_code == 201, analyst.text
    assert viewer.status_code == 201, viewer.text
    analyst_tokens = client.post(
        "/api/v1/auth/login", json={"email": ANALYST_EMAIL, "password": ANALYST_PASSWORD}
    ).json()
    viewer_tokens = client.post(
        "/api/v1/auth/login", json={"email": VIEWER_EMAIL, "password": VIEWER_PASSWORD}
    ).json()
    return {
        "admin": {"tokens": admin_tokens, "user": admin_tokens["user"], "headers": admin_headers},
        "analyst": {"tokens": analyst_tokens, "user": analyst_tokens["user"], "headers": bearer(analyst_tokens["access_token"])},
        "viewer": {"tokens": viewer_tokens, "user": viewer_tokens["user"], "headers": bearer(viewer_tokens["access_token"])},
    }


def create_asset(
    client: TestClient,
    headers: dict,
    hostname: str = "api-prod-01",
    ip: str = "10.10.0.5",
    tags: list[str] | None = None,
) -> dict:
    response = client.post(
        "/api/v1/assets",
        headers=headers,
        json={
            "hostname": hostname,
            "ip": ip,
            "os": "Ubuntu 24.04 LTS",
            "criticality": "high",
            "tags": ["prod", "api"] if tags is None else tags,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()
