"""Security regression: modifying an audit row is detected by chain verification."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.models import AuditEvent

from .conftest import bearer, bootstrap_admin, create_asset


def test_audit_chain_detects_tamper(client: TestClient, app):
    tokens = bootstrap_admin(client)
    headers = bearer(tokens["access_token"])
    create_asset(client, headers, hostname="api-prod-01")
    create_asset(client, headers, hostname="api-prod-02", ip="10.10.0.6")

    initial = client.get("/api/v1/audit/verify", headers=headers)
    assert initial.status_code == 200 and initial.json()["valid"] is True

    listing = client.get("/api/v1/audit?page_size=100", headers=headers).json()["items"]
    first_id = listing[-1]["id"]

    async def tamper():
        async with app.state.db.session_factory() as session:
            row = (
                await session.execute(select(AuditEvent).where(AuditEvent.id == first_id))
            ).scalar_one()
            row.diff = {"tampered": True}
            await session.commit()

    client.portal.call(tamper)

    broken = client.get("/api/v1/audit/verify", headers=headers)
    assert broken.status_code == 200
    result = broken.json()
    assert result["valid"] is False
    assert result["first_broken_id"] == first_id
    assert "payload" in result["reason"]
    assert result["checked"] >= 1
    # Verification itself never mutates or repairs the chain.
    assert client.get("/api/v1/audit/verify", headers=headers).json()["valid"] is False
