"""Security regression: only private/loopback/link-local asset IPs are accepted."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from .conftest import bearer, bootstrap_admin


@pytest.mark.parametrize(
    "public_ip",
    ["8.8.8.8", "1.1.1.1", "172.32.0.1", "203.0.113.10", "2001:4860:4860::8888", "not-an-ip", ""],
)
def test_no_public_ip_accepted(client: TestClient, public_ip: str):
    tokens = bootstrap_admin(client)
    headers = bearer(tokens["access_token"])
    response = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "external-host", "ip": public_ip, "criticality": "high"},
    )
    assert response.status_code == 422, response.text


@pytest.mark.parametrize("private_ip", ["10.0.0.5", "172.16.5.4", "192.168.1.20", "127.0.0.1", "fd00::10", "169.254.1.2"])
def test_private_ips_are_accepted(client: TestClient, private_ip: str):
    tokens = bootstrap_admin(client)
    headers = bearer(tokens["access_token"])
    response = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "internal-host", "ip": private_ip},
    )
    assert response.status_code == 201, response.text


def test_patch_also_rejects_public_ip(client: TestClient):
    tokens = bootstrap_admin(client)
    headers = bearer(tokens["access_token"])
    created = client.post(
        "/api/v1/assets", headers=headers, json={"hostname": "internal-host", "ip": "10.0.0.5"}
    ).json()
    response = client.patch(
        f"/api/v1/assets/{created['id']}", headers=headers, json={"ip": "8.8.4.4"}
    )
    assert response.status_code == 422
