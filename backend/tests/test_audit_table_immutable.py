"""Security regression: audit trail is append-only by API design and DB grants.

A live PostgreSQL role-level check requires a non-superuser application role. Set
``SENTINELOPS_TEST_DB_ROLE=1`` against a configured PostgreSQL database to enforce the
runtime UPDATE/DELETE denial; SQLite and the default CI test database check the static
guarantees instead.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from .conftest import bearer, bootstrap_admin, create_asset

MIGRATION = (
    Path(__file__).resolve().parents[1] / "alembic" / "versions" / "20261223_0001_initial_schema.py"
)


def test_audit_table_immutable(client: TestClient):
    tokens = bootstrap_admin(client)
    headers = bearer(tokens["access_token"])
    create_asset(client, headers, hostname="api-prod-01")
    schema = client.get("/openapi.json").json()
    audit_methods: set[str] = set()
    for path, operations in schema["paths"].items():
        if path.startswith("/api/v1/audit"):
            audit_methods.update(method.upper() for method in operations)
    assert audit_methods <= {"GET"}, f"unexpected mutating audit route: {audit_methods}"
    assert not any("/audit" in path and method in {"PATCH", "PUT", "DELETE"} for path, ops in schema["paths"].items() for method in ops)

    migration_text = MIGRATION.read_text(encoding="utf-8")
    assert "REVOKE UPDATE, DELETE ON audit_events" in migration_text
    assert "GRANT SELECT, INSERT ON audit_events" in migration_text

    # Chain verification endpoint is read-only and available only to admins.
    assert client.get("/api/v1/audit/verify", headers=headers).json()["valid"] is True
    assert client.get("/api/v1/audit/verify").status_code == 401
    assert client.get("/api/v1/audit/verify", headers=bearer(tokens["access_token"])).status_code == 200


@pytest.mark.skipif(os.environ.get("SENTINELOPS_TEST_DB_ROLE") != "1", reason="requires PostgreSQL app-role setup")
def test_audit_update_denied_for_app_role():  # pragma: no cover - environment specific
    import psycopg

    url = os.environ["DATABASE_URL"].replace("postgresql+psycopg://", "postgresql://")
    with psycopg.connect(url) as connection:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            connection.execute("UPDATE audit_events SET action = 'tampered' WHERE id = 1")
            connection.commit()
