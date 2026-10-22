"""Application settings, read from ADIS_* environment variables or a local .env file."""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime configuration for the ADIS ingestion gateway.

    Every field can be overridden with an environment variable named ``ADIS_<FIELD>``
    (for example ``ADIS_PORT=9000``) or with the same line in a ``.env`` file in the
    working directory. No secrets are needed at this stage.
    """

    model_config = SettingsConfigDict(
        env_prefix="ADIS_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "ADIS Ingestion Gateway"
    environment: Literal["development", "lab", "production"] = "development"

    # Server options, used by `python -m adis.gateway` and the `adis-gateway` command.
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    reload: bool = False
    log_level: Literal["critical", "error", "warning", "info", "debug"] = "info"
    docs_enabled: bool = True

    # Input limits.
    max_body_bytes: int = Field(default=64 * 1024, ge=1024)
    max_metadata_bytes: int = Field(default=16 * 1024, ge=256)
    max_metadata_depth: int = Field(default=5, ge=1, le=32)
    max_future_skew_seconds: int = Field(default=300, ge=0)
    # POST /api/security-events/batch: many events per request (used by the flow collector).
    max_batch_body_bytes: int = Field(default=4 * 1024 * 1024, ge=1024)
    max_batch_events: int = Field(default=1000, ge=1, le=10000)

    # Kafka. With kafka_enabled=false the gateway only validates ("status": "validated_only").
    kafka_enabled: bool = True
    kafka_bootstrap_servers: str = "localhost:9092"
    kafka_client_id: str = "adis-gateway"
    kafka_publish_timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    kafka_connect_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    kafka_reconnect_backoff_seconds: float = Field(default=2.0, ge=0, le=300)

    # PostgreSQL. Passwords and API keys come only from the environment or .env (never from
    # code or tracked files); see .env.example and deploy/postgres/new-dev-secrets.ps1.
    db_host: str = "127.0.0.1"
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str = "adis_db"
    db_sslmode: Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"] = (
        "prefer"
    )
    db_migrator_user: str = "adis_migrator"
    db_migrator_password: SecretStr | None = None
    db_ingest_user: str = "adis_ingest"
    db_ingest_password: SecretStr | None = None
    db_readonly_user: str = "adis_readonly"
    db_readonly_password: SecretStr | None = None
    db_superuser: str = "postgres"
    db_superuser_password: SecretStr | None = None  # restore tests only
    db_pool_size: int = Field(default=5, ge=1, le=50)
    db_max_overflow: int = Field(default=5, ge=0, le=50)
    db_pool_timeout_seconds: float = Field(default=10, gt=0, le=120)
    db_connect_timeout_seconds: int = Field(default=5, ge=1, le=60)
    db_statement_timeout_ms: int = Field(default=15_000, ge=100, le=600_000)
    # Read-only query API (/api/database, /api/network, /api/security, /api/collectors).
    db_api_enabled: bool = False
    api_read_key: SecretStr | None = None  # X-ADIS-API-Key for network and system data
    api_auth_read_key: SecretStr | None = None  # also allows authentication / user activity data
    db_api_max_page_size: int = Field(default=200, ge=1, le=1000)
    # Account names in authentication data: stored as reported ("off") or as keyed HMAC-SHA256
    # pseudonyms ("hmac", needs db_pseudonymization_key).
    db_account_pseudonymization: Literal["off", "hmac"] = "off"
    db_pseudonymization_key: SecretStr | None = None


@lru_cache
def get_settings() -> Settings:
    return Settings()
