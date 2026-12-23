"""Application configuration loaded from environment variables / .env."""

from __future__ import annotations

from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

WEAK_SECRET_MARKERS = ("change-me", "insecure", "dev-only", "secret")


class Settings(BaseSettings):
    """Runtime settings.

    All values can be overridden through environment variables (see ``.env.example``).
    """

    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "SentinelOps"
    environment: str = "development"
    api_prefix: str = "/api/v1"

    database_url: str = "sqlite+aiosqlite:///./sentinelops.db"
    redis_url: str = "redis://localhost:6379/0"

    jwt_secret: str = "dev-only-insecure-secret-change-me-0123456789abcdef"
    jwt_access_ttl_min: int = 15
    jwt_refresh_ttl_days: int = 7
    mfa_token_ttl_sec: int = 300

    cors_origins: str = "http://localhost:3000"

    rate_limit_per_min: int = 100
    login_rate_limit_per_min: int = 5
    login_rate_limit_per_hour: int = 15
    asset_key_rate_limit_per_min: int = 500

    max_body_bytes: int = 5 * 1024 * 1024
    max_log_batch_events: int = 5000

    auto_create_tables: bool = True
    alert_dedup_minutes: int = 30

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment.lower() in {"production", "prod"}

    @model_validator(mode="after")
    def _validate_production_secret(self) -> "Settings":
        if self.is_production:
            lowered = self.jwt_secret.lower()
            if len(self.jwt_secret) < 32 or any(marker in lowered for marker in WEAK_SECRET_MARKERS):
                raise ValueError(
                    "JWT_SECRET must be a strong random value (>= 32 chars) in production"
                )
        return self


@lru_cache
def get_settings() -> Settings:
    return Settings()
