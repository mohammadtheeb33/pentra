"""Configuration of the Windows authentication collector.

The defaults below match ``config/windows_auth.toml``; a test keeps the two in sync.
"""

from pathlib import Path
from typing import Literal

from pydantic import Field

from adis.collectors.base_config import StrictModel, read_toml
from adis.collectors.windows_eventlog.config import PollingConfig

# Event IDs this collector knows how to convert.
SupportedEventId = Literal[4624, 4625, 4634, 4647, 4648, 4740]


class AuthFilterConfig(StrictModel):
    """Which Security events are collected.

    ``exclude_accounts`` patterns use * and ? wildcards and match, case-insensitively,
    either the bare account name or "DOMAIN\\name".
    """

    event_ids: list[SupportedEventId] = Field(
        default_factory=lambda: [4624, 4625, 4634, 4648, 4740]
    )
    exclude_logon_types: list[int] = Field(default_factory=lambda: [5])
    exclude_accounts: list[str] = Field(default_factory=list)


class ActivityConfig(StrictModel):
    """Session start/end records derived from logon (4624) and logoff (4634) events."""

    enabled: bool = True
    logon_types: list[int] = Field(default_factory=lambda: [2, 7, 10, 11])
    exclude_accounts: list[str] = Field(
        default_factory=lambda: [
            "SYSTEM",
            "LOCAL SERVICE",
            "NETWORK SERVICE",
            "ANONYMOUS LOGON",
            "DWM-*",
            "UMFD-*",
            "*$",
        ]
    )
    max_open_sessions: int = Field(default=1000, ge=10, le=100_000)


class AuthPrivacyConfig(StrictModel):
    include_user_sid: bool = False
    include_process_name: bool = True
    # 4625 for a name that is not an account: the typed "name" may be a mistyped password.
    redact_unknown_account_names: bool = True


class AuthCollectorConfig(PollingConfig):
    channel: str = Field(default="Security", min_length=1)
    state_file: Path = Path(".adis/windows_auth_state.json")
    filters: AuthFilterConfig = Field(default_factory=AuthFilterConfig)
    activity: ActivityConfig = Field(default_factory=ActivityConfig)
    privacy: AuthPrivacyConfig = Field(default_factory=AuthPrivacyConfig)


def load_auth_config(path: Path | None) -> AuthCollectorConfig:
    """Read a TOML configuration file, or return the defaults when ``path`` is None."""
    if path is None:
        return AuthCollectorConfig()
    return AuthCollectorConfig.model_validate(read_toml(path))
