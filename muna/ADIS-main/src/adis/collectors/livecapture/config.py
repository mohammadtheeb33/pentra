"""Configuration of the live capture collector.

It extends the PCAP processor settings (flow windows, allowed networks, retries) with the
capture safeguards. The defaults below match ``config/live_capture.toml``; a test keeps the two
in sync.
"""

from pathlib import Path

from pydantic import Field, model_validator

from adis.collectors.base_config import read_toml
from adis.collectors.pcap.config import PcapConfig


class LiveCaptureConfig(PcapConfig):
    # If not empty, only these interface names may be selected.
    allowed_interfaces: list[str] = Field(default_factory=list)
    # Off: only traffic addressed to or sent by this computer reaches the adapter. On: other
    # devices' traffic on the segment is visible too, so it requires allowed_networks.
    promiscuous: bool = False
    # Keep only packets to or from this computer's own addresses (ignored in promiscuous mode,
    # where allowed_networks limits the capture instead).
    local_traffic_only: bool = True
    # Extra capture filter (BPF syntax), e.g. "tcp or udp". Empty: none.
    capture_filter: str = ""
    # Bytes kept per packet: enough for link, IP and TCP/UDP headers, so payloads are mostly
    # not captured at all; what is captured beyond the headers is never parsed or stored.
    snaplen: int = Field(default=160, ge=96, le=65_535)
    # ADIS's own Kafka traffic, excluded to avoid capturing the pipeline itself (matters when
    # capturing on a loopback adapter). The gateway's own port is always excluded.
    exclude_tcp_ports: list[int] = Field(default_factory=lambda: [9092])
    default_duration_seconds: float = Field(default=60, gt=0, le=86_400)
    max_duration_seconds: float = Field(default=3600, gt=0, le=86_400)
    # Packets waiting to be aggregated, and finished flows waiting to be sent.
    queue_size: int = Field(default=10_000, ge=100, le=1_000_000)
    max_pending_flows: int = Field(default=10_000, ge=10, le=1_000_000)
    status_interval_seconds: float = Field(default=10, ge=1, le=3600)
    status_file: Path = Path(".adis/live_capture_status.json")
    give_up_after_seconds: float = Field(default=120, ge=0, le=86_400)

    @model_validator(mode="after")
    def _duration_bounds(self) -> "LiveCaptureConfig":
        if self.default_duration_seconds > self.max_duration_seconds:
            raise ValueError("default_duration_seconds must not exceed max_duration_seconds")
        return self


def load_live_config(path: Path | None) -> LiveCaptureConfig:
    """Read a TOML configuration file, or return the defaults when ``path`` is None."""
    if path is None:
        return LiveCaptureConfig()
    return LiveCaptureConfig.model_validate(read_toml(path))
