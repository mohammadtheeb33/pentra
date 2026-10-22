"""Configuration of the network flow summary (defaults match config/flow_summary.toml)."""

from pathlib import Path
from typing import Literal

from pydantic import Field, IPvAnyNetwork, field_validator

from adis.collectors.base_config import StrictModel, read_toml


class Subnet(StrictModel):
    name: str = Field(min_length=1, max_length=64)
    cidr: IPvAnyNetwork


class Anonymization(StrictModel):
    # none: addresses as collected. truncate: only the network part (/24 for IPv4, /48 for IPv6
    # by default). hash: keyed HMAC-SHA256 pseudonyms; the key comes from the environment
    # variable named in hash_key_env (with no key set, a random per-run key is used, so values
    # are not comparable across runs).
    mode: Literal["none", "truncate", "hash"] = "none"
    ipv4_prefix: int = Field(default=24, ge=0, le=32)
    ipv6_prefix: int = Field(default=48, ge=0, le=128)
    hash_key_env: str = "ADIS_SUMMARY_HASH_KEY"


class SummaryConfig(StrictModel):
    # Window lengths in seconds; a summary is produced for every window of every length.
    window_seconds: list[int] = Field(default_factory=lambda: [60, 300])
    # flow_end: a flow counts in the window where it ended (or its event timestamp when the
    # exporter reported no times). observation_time: when the collector received it.
    time_basis: Literal["flow_end", "observation_time"] = "flow_end"
    # In --follow mode a window is closed this long after the newest flow passed its end.
    allowed_lateness_seconds: float = Field(default=120, ge=0, le=86_400)
    top_n: int = Field(default=10, ge=1, le=1000)
    # Event sources to include: network_flow_collector (NetFlow/IPFIX), pcap, live_capture.
    include_sources: list[str] = Field(default_factory=lambda: ["network_flow_collector"])
    # When several exporters report the same directional 5-tuple in one window, count it once,
    # from the exporter with the highest priority (then: unsampled first, then most bytes).
    dedup_across_exporters: bool = True
    exporter_priority: dict[str, int] = Field(default_factory=dict)
    # Exporters that should report; those without flows in a window are listed as missing.
    expected_exporters: list[str] = Field(default_factory=list)
    internal_networks: list[IPvAnyNetwork] = Field(default_factory=list)
    subnets: list[Subnet] = Field(default_factory=list)
    anonymization: Anonymization = Field(default_factory=Anonymization)
    # Where --output-dir writes summary files; 0 keeps all, N keeps the newest N files.
    max_summary_files: int = Field(default=0, ge=0)

    @field_validator("window_seconds")
    @classmethod
    def _windows(cls, value: list[int]) -> list[int]:
        if not value or any(seconds < 10 or seconds > 86_400 for seconds in value):
            raise ValueError("window_seconds must list lengths between 10 and 86400 seconds")
        return sorted(set(value))


def load_summary_config(path: Path | None) -> SummaryConfig:
    if path is None:
        return SummaryConfig()
    return SummaryConfig.model_validate(read_toml(path))
