"""Configuration of the PCAP flow processor.

The defaults below match ``config/pcap.toml``; a test keeps the two in sync.
"""

from pathlib import Path

from pydantic import Field, IPvAnyNetwork

from adis.collectors.base_config import GatewayConfig, read_toml


class PcapConfig(GatewayConfig):
    # Name of the capture point, sent as "hostname". Empty: this computer's name.
    sensor_name: str = ""
    # A flow ends when no packet arrived for idle_timeout_seconds, or when it has lasted
    # active_timeout_seconds (a long flow is then reported in several records).
    idle_timeout_seconds: float = Field(default=30, gt=0, le=86_400)
    active_timeout_seconds: float = Field(default=120, gt=0, le=86_400)
    # Upper bound on flows kept in memory; when reached, the least recently active is ended.
    max_active_flows: int = Field(default=100_000, ge=100, le=10_000_000)
    # Only report flows with at least one address in these networks. Empty: no restriction.
    allowed_networks: list[IPvAnyNetwork] = Field(default_factory=list)
    # Gateway or Kafka unavailable: retry each flow, pausing retry_initial_seconds (doubling up
    # to retry_max_seconds), and stop the run after give_up_after_seconds without success.
    retry_initial_seconds: float = Field(default=2, gt=0, le=3600)
    retry_max_seconds: float = Field(default=30, gt=0, le=3600)
    give_up_after_seconds: float = Field(default=300, ge=0, le=86_400)


def load_pcap_config(path: Path | None) -> PcapConfig:
    """Read a TOML configuration file, or return the defaults when ``path`` is None."""
    if path is None:
        return PcapConfig()
    return PcapConfig.model_validate(read_toml(path))
