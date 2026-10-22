"""Authorized exporters, their counters, and export sequence tracking.

Exporters number their exports, so the collector can estimate what never arrived:

* NetFlow v5 and IPFIX count data records (the next export starts at sequence + records).
* NetFlow v9 counts export packets (one per packet, including packets that carry only
  templates, which produce no flow records: v9 gap estimates are therefore upper bounds).

Within one sequence "epoch" the estimate is ``expected - received``. A sequence number behind
the newest by at most the reorder window is a late (reordered) export. A larger step back, or a
NetFlow v9 exporter whose uptime fell back to the first minutes, starts a new epoch and counts
as a restart. These are estimates from what arrived; they are reported as such.
"""

import threading
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any

from adis.collectors.flowcollector.config import ExporterConfig
from adis.collectors.flowcollector.normalize import ExporterInfo, FlowRecord, iso_utc_ns

_MOD = 2**32
_RECENT_SEQUENCES = 4096
_RESTART_UPTIME_MS = 15 * 60 * 1000
_MAX_UNAUTHORIZED_SOURCES = 256


def _forward(a: int, b: int) -> int:
    """Signed distance from sequence ``b`` to ``a`` (32-bit wrap-around)."""
    return (a - b + _MOD // 2) % _MOD - _MOD // 2


@dataclass
class SequenceStream:
    """Sequence state of one (exporter, protocol, observation domain)."""

    protocol: str
    domain: int
    unit: str  # "records", "packets" or "datagrams"
    window: int
    epoch_start: int | None = None
    expected_end: int = 0  # position after the newest export, relative to epoch_start
    received: int = 0  # records (or distinct packets) received in this epoch
    missing_before: int = 0  # estimated missing in earlier epochs
    reordered: int = 0
    restarts: int = 0
    last_sequence: int | None = None
    max_uptime_ms: int | None = None
    _recent: OrderedDict[int, int] = field(default_factory=OrderedDict)

    def observe(self, sequence: int, *, uptime_ms: int | None = None) -> None:
        """Account for one received record that came in the export numbered ``sequence``."""
        if self.epoch_start is None or self._is_restart(sequence, uptime_ms):
            if self.epoch_start is not None:
                self.missing_before += self._missing_in_epoch()
                self.restarts += 1
            self.epoch_start, self.expected_end, self.received = sequence, 0, 0
            self._recent.clear()
            self.max_uptime_ms = None
        offset = _forward(sequence, self.epoch_start)
        if offset < 0:  # a late export from before the first one seen in this epoch
            self.epoch_start = sequence
            self.expected_end -= offset
        position = (sequence - self.epoch_start) % _MOD
        if uptime_ms is not None:
            self.max_uptime_ms = max(self.max_uptime_ms or 0, uptime_ms)
        known = sequence in self._recent
        if not known and position < self.expected_end and self.received:
            self.reordered += 1
        count = self._recent.pop(sequence, 0) + 1
        self._recent[sequence] = count
        if len(self._recent) > _RECENT_SEQUENCES:
            self._recent.popitem(last=False)
        if self.unit == "records":
            self.received += 1
            self.expected_end = max(self.expected_end, position + count)
        elif not known:  # packets / datagrams: one per distinct sequence number
            self.received += 1
            self.expected_end = max(self.expected_end, position + 1)
        self.last_sequence = sequence

    def _is_restart(self, sequence: int, uptime_ms: int | None) -> bool:
        assert self.epoch_start is not None
        newest = (self.epoch_start + self.expected_end) % _MOD
        behind = -_forward(sequence, newest)
        if behind > self.window:
            return True
        return bool(
            behind > 0
            and uptime_ms is not None
            and self.max_uptime_ms is not None
            and uptime_ms < _RESTART_UPTIME_MS
            and self.max_uptime_ms - uptime_ms > _RESTART_UPTIME_MS
        )

    def _missing_in_epoch(self) -> int:
        return max(self.expected_end - self.received, 0)

    @property
    def missing_estimate(self) -> int:
        return self.missing_before + self._missing_in_epoch()

    def snapshot(self) -> dict[str, Any]:
        return {
            "export_protocol": self.protocol,
            "observation_domain_id": self.domain,
            "sequence_unit": self.unit,
            "last_sequence": self.last_sequence,
            f"{self.unit}_received": self.received,
            f"{self.unit}_missing_estimate": self.missing_estimate,
            "reordered_exports": self.reordered,
            "restarts_detected": self.restarts,
        }


@dataclass
class ExporterState:
    config: ExporterConfig
    reorder_window_records: int
    reorder_window_packets: int
    first_seen_ns: int | None = None
    last_seen_ns: int | None = None
    counters: Counter[str] = field(default_factory=Counter)
    sampling: dict[str, Any] = field(default_factory=dict)
    streams: dict[tuple[str, int], SequenceStream] = field(default_factory=dict)

    @property
    def info(self) -> ExporterInfo:
        return ExporterInfo(
            id=self.config.id,
            type=self.config.type,
            site=self.config.site,
            sampling_interval=self.config.sampling_interval,
            synthetic=self.config.synthetic,
        )

    def seen(self, record: FlowRecord) -> None:
        self.first_seen_ns = self.first_seen_ns or record.received_ns
        self.last_seen_ns = max(self.last_seen_ns or 0, record.received_ns)
        self.counters["records_received"] += 1

    def track(self, record: FlowRecord, metadata: dict[str, Any]) -> None:
        key = (record.export_protocol, record.observation_domain_id)
        stream = self.streams.get(key)
        if stream is None:
            window = (
                self.reorder_window_records
                if record.sequence_unit == "records"
                else self.reorder_window_packets
            )
            stream = SequenceStream(record.export_protocol, key[1], record.sequence_unit, window)
            self.streams[key] = stream
        uptime = None
        if record.export_protocol == "netflow_v9":
            uptime = record.raw.get("end_sysuptime_ms")
        stream.observe(record.sequence, uptime_ms=uptime if isinstance(uptime, int) else None)
        self.sampling[f"{key[0]}/{key[1]}"] = {
            "sampling_interval": metadata.get("sampling_interval"),
            "sampling_source": metadata.get("sampling_source"),
        }

    def state(self, now_ns: int, stale_after_seconds: float) -> str:
        if self.last_seen_ns is None:
            return "never_seen"
        if (now_ns - self.last_seen_ns) / 1e9 > stale_after_seconds:
            return "stale"
        return "active"

    def snapshot(self, now_ns: int, stale_after_seconds: float) -> dict[str, Any]:
        config = self.config
        return {
            "exporter_id": config.id,
            "address": str(config.address),
            "type": config.type,
            "site": config.site,
            "authorization": config.authorization,
            "state": self.state(now_ns, stale_after_seconds),
            "first_seen": iso_utc_ns(self.first_seen_ns) if self.first_seen_ns else None,
            "last_seen": iso_utc_ns(self.last_seen_ns) if self.last_seen_ns else None,
            "counters": dict(sorted(self.counters.items())),
            "sampling": self.sampling,
            "streams": [stream.snapshot() for stream in self.streams.values()],
        }


class ExporterRegistry:
    """The exporters listed in the configuration; everything else is refused and counted."""

    def __init__(
        self,
        exporters: list[ExporterConfig],
        *,
        reorder_window_records: int = 10_000,
        reorder_window_packets: int = 100,
    ) -> None:
        self._by_address = {
            str(exporter.address): ExporterState(
                exporter, reorder_window_records, reorder_window_packets
            )
            for exporter in exporters
        }
        self._by_id = {state.config.id: state for state in self._by_address.values()}
        self.unauthorized: Counter[str] = Counter()
        self.lock = threading.Lock()

    def lookup(self, address: str) -> ExporterState | None:
        return self._by_address.get(address)

    def lookup_id(self, exporter_id: str | None) -> ExporterState | None:
        return self._by_id.get(exporter_id) if exporter_id else None

    def refuse(self, address: str) -> bool:
        """Count a record from an unlisted address; True the first time that address is seen."""
        first = address not in self.unauthorized
        if first and len(self.unauthorized) >= _MAX_UNAUTHORIZED_SOURCES:
            address = "(other addresses)"
            first = False
        self.unauthorized[address] += 1
        return first

    def exporters(self) -> list[ExporterState]:
        return list(self._by_address.values())
