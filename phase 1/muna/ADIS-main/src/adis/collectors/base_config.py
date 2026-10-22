"""Configuration pieces shared by every collector."""

import tomllib
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class GatewayConfig(StrictModel):
    """Where collected events are sent, and what counts as delivered."""

    gateway_url: str = "http://127.0.0.1:8000/api/security-event"
    request_timeout_seconds: float = Field(default=15, gt=0, le=120)
    require_published: bool = True

    @field_validator("gateway_url")
    @classmethod
    def _http_url(cls, value: str) -> str:
        if not value.startswith(("http://", "https://")):
            raise ValueError("gateway_url must start with http:// or https://")
        return value


def read_toml(path: Path) -> dict[str, Any]:
    """Parse a TOML file. A UTF-8 byte order mark is accepted: Windows PowerShell 5.1 adds one."""
    return tomllib.loads(path.read_bytes().decode("utf-8-sig"))
