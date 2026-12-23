"""Security regression: login failures do not reveal whether an account exists."""

from __future__ import annotations

import statistics
import time

from fastapi.testclient import TestClient

from .conftest import ADMIN_EMAIL, bootstrap_admin


def test_login_no_user_enumeration(client: TestClient):
    bootstrap_admin(client)
    unknown_email = "nobody@example.com"
    wrong_password = "definitely-wrong-password"

    def attempt(email: str) -> tuple[int, str, float]:
        started = time.perf_counter()
        response = client.post(
            "/api/v1/auth/login", json={"email": email, "password": wrong_password}
        )
        elapsed = time.perf_counter() - started
        return response.status_code, response.json()["detail"], elapsed

    existing_code, existing_detail, _ = attempt(ADMIN_EMAIL)
    unknown_code, unknown_detail, _ = attempt(unknown_email)
    assert existing_code == unknown_code == 401
    assert existing_detail == unknown_detail == "invalid credentials"

    existing_times, unknown_times = [], []
    for _ in range(3):
        existing_times.append(attempt(ADMIN_EMAIL)[2])
        unknown_times.append(attempt(unknown_email)[2])
    existing_median = statistics.median(existing_times)
    unknown_median = statistics.median(unknown_times)
    # Both paths perform one Argon2id verification (real hash vs. dummy hash). Allow generous
    # headroom for noisy shared CI runners while catching obvious timing side channels.
    assert existing_median > 0.005
    assert unknown_median > 0.005
    ratio = max(existing_median, unknown_median) / max(min(existing_median, unknown_median), 1e-6)
    assert ratio < 3.0, f"login timing differs too much: existing={existing_median:.4f}s unknown={unknown_median:.4f}s"
