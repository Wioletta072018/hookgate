from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Any, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

# The Standard Webhooks example schedule: after the first attempt, retries after 5 s, 5 min,
# 30 min, 2 h, 5 h, 10 h, 14 h, 20 h and 24 h, about three days in all.
DEFAULT_RETRY_SCHEDULE = (5, 300, 1800, 7200, 18000, 36000, 50400, 72000, 86400)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="HOOKGATE_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./hookgate.db"
    # Fernet keys, comma-separated: the first encrypts, every one decrypts (key rotation).
    secret_key: SecretStr | None = None
    log_level: str = "INFO"
    log_format: Literal["text", "json"] = "text"
    public_base_url: str = "http://localhost:8000"

    # Inbound
    max_body_bytes: int = Field(default=256 * 1024, ge=1024)
    timestamp_tolerance_s: int = Field(default=300, ge=10)
    monobank_api_url: str = "https://api.monobank.ua"
    # Webhooks verified and stored at once per web process; 0: 4 on SQLite, 16 on PostgreSQL.
    ingest_concurrency: int = Field(default=0, ge=0, le=200)

    # Delivery
    retry_schedule: Annotated[list[int], NoDecode] = Field(
        default_factory=lambda: list(DEFAULT_RETRY_SCHEDULE)
    )
    retry_jitter: float = Field(default=0.1, ge=0, le=0.5)
    max_delivery_age_s: int = Field(default=4 * 24 * 3600, ge=60)
    delivery_timeout_s: float = Field(default=15.0, gt=0, le=120)
    worker_concurrency: int = Field(default=32, ge=1, le=1000)
    # Per worker process; with N worker processes a destination gets up to N times this.
    destination_concurrency: int = Field(default=4, ge=1, le=100)
    # How often an idle worker looks for due deliveries (a read-only query).
    worker_poll_s: float = Field(default=0.25, gt=0, le=60)
    circuit_threshold: int = Field(default=5, ge=1)
    circuit_base_s: int = Field(default=30, ge=1)
    circuit_max_s: int = Field(default=1800, ge=1)
    retry_after_max_s: int = Field(default=3600, ge=1)
    allow_private_destinations: bool = False
    allow_http_destinations: bool = False
    egress_proxy: str | None = None

    # Operations
    retention_days: int = Field(default=30, ge=1)
    metrics_public: bool = False
    session_ttl_s: int = Field(default=8 * 3600, ge=300)

    @field_validator("retry_schedule", mode="before")
    @classmethod
    def _schedule(cls, value: Any) -> Any:
        if isinstance(value, str):
            parts = [part.strip() for part in value.split(",") if part.strip()]
            try:
                return [int(part) for part in parts]
            except ValueError:
                raise ValueError(
                    f"затримки — цілі секунди через кому, наприклад 5,300,1800; а не {value!r}"
                ) from None
        return value

    @field_validator("retry_schedule")
    @classmethod
    def _positive(cls, value: list[int]) -> list[int]:
        if not value or any(delay < 0 for delay in value):
            raise ValueError("потрібна хоча б одна затримка, і жодна не може бути від'ємною")
        return value

    @field_validator("log_level")
    @classmethod
    def _level(cls, value: str) -> str:
        level = value.strip().upper()
        if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
            raise ValueError(f"рівень — DEBUG, INFO, WARNING, ERROR або CRITICAL, а не {value!r}")
        return level

    @field_validator("public_base_url")
    @classmethod
    def _base_url(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError(f"адреса має починатися з http:// або https://, а не {value!r}")
        return value.rstrip("/")

    @property
    def max_attempts(self) -> int:
        return len(self.retry_schedule) + 1


@lru_cache
def get_settings() -> Settings:
    return Settings()
