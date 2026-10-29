"""Operator API configuration, separate from ingestion credentials."""

from urllib.parse import urlsplit

from pydantic import Field, field_validator, model_validator

from apps.response_engine.settings import ResponseEngineServiceSettings
from packages.config import AuthSettings, Environment


class OperatorApiSettings(ResponseEngineServiceSettings, AuthSettings):
    """Database, JWT and Phase 4 operator policy settings."""

    operator_api_host: str = "127.0.0.1"
    operator_api_port: int = Field(default=8001, ge=1, le=65535)
    operator_cors_origins: str = "http://localhost:3000,http://127.0.0.1:3000"
    operator_jwks_cache_seconds: int = Field(default=300, ge=30, le=3600)
    operator_sensor_server_url: str = Field(
        default="http://127.0.0.1:8000",
        pattern=r"^https?://[^\s/]+(:[0-9]{1,5})?/?$",
        description="Ingestion API origin that generated sensor configurations send to.",
    )

    @field_validator("operator_cors_origins")
    @classmethod
    def _check_origins(cls, value: str) -> str:
        origins = [part.strip() for part in value.split(",")]
        for origin in origins:
            parsed = urlsplit(origin)
            if (
                parsed.scheme not in {"http", "https"}
                or not parsed.hostname
                or parsed.username
                or parsed.password
                or parsed.path
                or parsed.query
                or parsed.fragment
                or "*" in origin
            ):
                raise ValueError("operator CORS origins must be explicit http(s) origins")
        return ",".join(origins)

    @model_validator(mode="after")
    def _secure_deployed_origins(self) -> "OperatorApiSettings":
        if self.app_env in {Environment.STAGING, Environment.PRODUCTION}:
            if any(not origin.startswith("https://") for origin in self.cors_origins):
                raise ValueError("operator CORS origins must use HTTPS outside development")
            if not self.jwt_issuer.startswith("https://"):
                raise ValueError("operator JWT issuer must use HTTPS outside development")
        return self

    @property
    def cors_origins(self) -> list[str]:
        """The exact browser origins allowed to call this API."""
        return self.operator_cors_origins.split(",")
