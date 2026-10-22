"""Configuration of the Windows Event Log collectors, read from TOML files.

``PollingConfig`` holds the settings every Event Log based collector shares (gateway, timing,
retries, checkpoint file). ``CollectorConfig`` adds the System/Application channel filters.
The defaults below match ``config/windows_eventlog.toml``; a test keeps the two in sync.
"""

from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator

from adis.collectors.base_config import GatewayConfig, StrictModel, read_toml

LevelName = Literal["critical", "error", "warning", "information", "verbose"]


class ChannelConfig(StrictModel):
    """Which events of one channel are collected.

    An event is collected when its level is in ``levels`` or its ID is in
    ``extra_event_ids``, unless its ID is in ``exclude_event_ids`` or its provider is in
    ``exclude_providers``.
    """

    name: str = Field(min_length=1)
    enabled: bool = True
    levels: list[LevelName] = Field(default_factory=lambda: ["critical", "error", "warning"])
    extra_event_ids: list[int] = Field(default_factory=list)
    exclude_event_ids: list[int] = Field(default_factory=list)
    exclude_providers: list[str] = Field(default_factory=list)


class PrivacyConfig(StrictModel):
    """What event content may leave the computer."""

    include_event_data: bool = True
    include_message: bool = False
    include_user_sid: bool = False
    max_field_length: int = Field(default=256, ge=16, le=4096)
    max_fields: int = Field(default=32, ge=1, le=200)
    max_message_length: int = Field(default=1024, ge=64, le=8192)
    drop_event_data_fields: list[str] = Field(default_factory=list)


def _default_channels() -> list[ChannelConfig]:
    return [
        ChannelConfig(
            name="System",
            extra_event_ids=[1, 12, 13, 19, 104, 1074, 6005, 6006, 7040, 7045],
            exclude_event_ids=[10016],
        ),
        ChannelConfig(name="Application", extra_event_ids=[1033, 1034, 11707, 11724]),
    ]


class PollingConfig(GatewayConfig):
    """Settings shared by every Windows Event Log based collector."""

    poll_interval_seconds: float = Field(default=5, ge=0.5, le=3600)
    max_events_per_poll: int = Field(default=500, ge=1, le=10_000)
    initial_backfill_minutes: int = Field(default=0, ge=0, le=7 * 24 * 60)
    retry_initial_seconds: float = Field(default=5, gt=0, le=3600)
    retry_max_seconds: float = Field(default=60, gt=0, le=3600)
    channel_retry_seconds: float = Field(default=60, gt=0, le=3600)
    state_file: Path = Path(".adis/windows_eventlog_state.json")


class CollectorConfig(PollingConfig):
    """System and Application log collector."""

    channels: list[ChannelConfig] = Field(default_factory=_default_channels)
    privacy: PrivacyConfig = Field(default_factory=PrivacyConfig)

    @field_validator("channels")
    @classmethod
    def _unique_channels(cls, value: list[ChannelConfig]) -> list[ChannelConfig]:
        if not value:
            raise ValueError("configure at least one channel")
        names = [channel.name.lower() for channel in value]
        if len(names) != len(set(names)):
            raise ValueError("channel names must be unique")
        return value


def load_config(path: Path | None) -> CollectorConfig:
    """Read a TOML configuration file, or return the defaults when ``path`` is None."""
    if path is None:
        return CollectorConfig()
    return CollectorConfig.model_validate(read_toml(path))
