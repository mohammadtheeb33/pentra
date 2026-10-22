"""Configuration of the centralized flow collector.

The defaults below match ``config/flow_collector.toml`` (apart from its example exporters); a
test keeps the two in sync. Every exporter must be listed: records from any other address are
counted and refused, never forwarded.
"""

import ipaddress
import re
from pathlib import Path
from typing import Literal

from pydantic import Field, IPvAnyAddress, field_validator, model_validator

from adis.collectors.base_config import GatewayConfig, StrictModel, read_toml
from adis.collectors.gateway_client import batch_url_for

_EXPORTER_ID = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})*")


class ExporterConfig(StrictModel):
    """A network device that is authorized to export flows to this collector."""

    # Stable name, used as the event "hostname" and as metadata.exporter_id.
    id: str
    # Source IP address its exports arrive from.
    address: IPvAnyAddress
    type: Literal["router", "switch", "firewall", "other"] = "other"
    site: str = ""  # building / location, free text
    description: str = ""
    # Who approved collecting this device's flows (free text, kept in the status file).
    authorization: str = ""
    # Packet sampling interval to assume when the exporter does not announce one
    # (1 = unsampled). None: report the sampling as unknown.
    sampling_interval: int | None = Field(default=None, ge=1, le=1_000_000)
    # A simulated exporter (adis-flow-simulate): its flows carry metadata.synthetic_test_data
    # and are stored as synthetic, never as real telemetry.
    synthetic: bool = False

    @field_validator("id")
    @classmethod
    def _check_id(cls, value: str) -> str:
        value = value.strip().lower()
        if not _EXPORTER_ID.fullmatch(value):
            raise ValueError("id must look like a host name, e.g. 'core-switch-b1'")
        return value


class ListenConfig(StrictModel):
    # Address the collector receives exports on. Keep 127.0.0.1 for local tests; for real
    # exporters use the address of the approved management/monitoring interface and set
    # allow_non_loopback = true. Never 0.0.0.0 / ::.
    address: IPvAnyAddress = ipaddress.ip_address("127.0.0.1")
    netflow_port: int = Field(default=2055, ge=1, le=65535)  # NetFlow v5/v9 and IPFIX
    sflow_port: int | None = Field(default=None, ge=1, le=65535)  # optional sFlow v5
    allow_non_loopback: bool = False

    @model_validator(mode="after")
    def _check_address(self) -> "ListenConfig":
        if self.address.is_unspecified:
            raise ValueError(
                "listen.address must be one specific interface address, never 0.0.0.0 or ::"
            )
        if not self.address.is_loopback and not self.allow_non_loopback:
            raise ValueError(
                f"listen.address {self.address} is not a loopback address: set "
                "listen.allow_non_loopback = true only for an approved management or "
                "monitoring interface"
            )
        return self


class GoFlow2Config(StrictModel):
    # Relative paths are resolved from the project folder.
    executable: str = ".adis/goflow2/goflow2-2.2.7-windows-amd64.exe"
    mapping_file: str = "deploy/goflow2/adis-mapping.yaml"
    # GoFlow2's own metrics/health endpoint; loopback only.
    metrics_address: str = "127.0.0.1:18080"
    workers: int = Field(default=2, ge=1, le=64)
    # Packets GoFlow2 may queue before decoding; beyond it GoFlow2 drops and counts them.
    queue_size: int = Field(default=100_000, ge=1000, le=10_000_000)

    @field_validator("metrics_address")
    @classmethod
    def _loopback_metrics(cls, value: str) -> str:
        host, _, port = value.rpartition(":")
        try:
            loopback = ipaddress.ip_address(host.strip("[]")).is_loopback
            valid_port = 1 <= int(port) <= 65535
        except ValueError:
            loopback = valid_port = False
        if not (loopback and valid_port):
            raise ValueError("metrics_address must be a loopback IP:PORT, e.g. 127.0.0.1:18080")
        return value


class FlowCollectorConfig(GatewayConfig):
    listen: ListenConfig = Field(default_factory=ListenConfig)
    goflow2: GoFlow2Config = Field(default_factory=GoFlow2Config)
    exporters: list[ExporterConfig] = Field(default_factory=list)

    # Flows waiting for the gateway. When full, reading from GoFlow2 pauses (backpressure); if
    # GoFlow2's own queue then fills, it drops packets and the drop is reported, never hidden.
    max_pending_flows: int = Field(default=50_000, ge=100, le=5_000_000)
    batch_size: int = Field(default=500, ge=1, le=10_000)
    batch_max_wait_seconds: float = Field(default=1.0, gt=0, le=60)
    retry_initial_seconds: float = Field(default=2, gt=0, le=3600)
    retry_max_seconds: float = Field(default=30, gt=0, le=3600)
    # On shutdown: keep sending for this long, then write what is left to undelivered_file.
    shutdown_timeout_seconds: float = Field(default=30, ge=0, le=3600)
    undelivered_file: Path = Path(".adis/flow_collector_undelivered.jsonl")

    # Recently seen event_uids, to skip records that arrive twice.
    dedup_cache_size: int = Field(default=200_000, ge=1000, le=10_000_000)
    # Sequence numbers this far behind the newest count as reordered, further as a restart.
    reorder_window_records: int = Field(default=10_000, ge=1)
    reorder_window_packets: int = Field(default=100, ge=1)
    # An exporter with no export for this long is reported as stale.
    exporter_stale_after_seconds: float = Field(default=300, gt=0)

    status_file: Path = Path(".adis/flow_collector_status.json")
    status_interval_seconds: float = Field(default=10, gt=0, le=3600)

    @model_validator(mode="after")
    def _unique_exporters(self) -> "FlowCollectorConfig":
        ids = [exporter.id for exporter in self.exporters]
        addresses = [exporter.address for exporter in self.exporters]
        if len(set(ids)) != len(ids):
            raise ValueError("exporter ids must be unique")
        if len(set(addresses)) != len(addresses):
            raise ValueError("each exporter address may be listed only once")
        return self

    @field_validator("gateway_url")
    @classmethod
    def _batch_capable(cls, value: str) -> str:
        batch_url_for(value)  # raises ValueError for URLs without a batch endpoint
        return value

    @property
    def batch_url(self) -> str:
        return batch_url_for(self.gateway_url)


def load_flow_collector_config(path: Path | None) -> FlowCollectorConfig:
    if path is None:
        return FlowCollectorConfig()
    return FlowCollectorConfig.model_validate(read_toml(path))
