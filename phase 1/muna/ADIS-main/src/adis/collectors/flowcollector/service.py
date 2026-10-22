"""The flow collector pipeline: GoFlow2 records -> checks -> normalized events -> gateway.

    reader thread   GoFlow2 stdout (or a file) -> parse -> authorized exporter? -> normalize
                    -> duplicate? -> sequence tracking -> bounded queue (blocks when full)
    sender thread   queue -> batches -> POST /api/security-events/batch -> per-event result:
                    published / rejected (counted, not resent) / retry (resent with backoff)
    status thread   counters + per-exporter coverage + GoFlow2 metrics -> status file and log

Nothing is dropped inside ADIS. When the queue is full the reader waits, so GoFlow2's own queue
fills; GoFlow2 then drops packets and counts them, and that count is reported. At shutdown the
sender keeps trying for ``shutdown_timeout_seconds``; flows still undelivered are written to
``undelivered_file`` (replay them with ``adis-flow-collector --replay``), not discarded.
"""

import json
import logging
import queue
import threading
import time
from collections import Counter, OrderedDict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from adis import __version__
from adis.collectors.flowcollector.config import FlowCollectorConfig
from adis.collectors.flowcollector.exporters import ExporterRegistry
from adis.collectors.flowcollector.normalize import (
    InvalidFlowRecord,
    normalize_flow,
    parse_line,
)
from adis.collectors.gateway_client import BatchDelivery, Delivery

logger = logging.getLogger("adis.flowcollector")

BatchSender = Callable[[Sequence[dict[str, Any]]], BatchDelivery]
COVERAGE_NOTE = (
    "Only traffic that crosses an interface of a listed exporter, and that the exporter "
    "reports, is observed. Flows inside a VLAN that never reach an exporting device, traffic "
    "of unlisted exporters and records lost before reaching the collector are not included."
)


class DedupCache:
    """Bounded memory of recently seen event_uids."""

    def __init__(self, size: int) -> None:
        self.size = size
        self._seen: OrderedDict[str, None] = OrderedDict()

    def seen(self, uid: str) -> bool:
        if uid in self._seen:
            self._seen.move_to_end(uid)
            return True
        self._seen[uid] = None
        if len(self._seen) > self.size:
            self._seen.popitem(last=False)
        return False


@dataclass
class Pending:
    exporter_id: str | None
    payload: dict[str, Any]


@dataclass
class _Stop:
    """Sentinel telling the sender that no more input will come."""


@dataclass
class Counters:
    values: Counter[str] = field(default_factory=Counter)
    invalid_by_reason: Counter[str] = field(default_factory=Counter)
    rejected_by_reason: Counter[str] = field(default_factory=Counter)
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add(self, name: str, amount: int = 1) -> None:
        with self.lock:
            self.values[name] += amount


class FlowCollectorPipeline:
    def __init__(
        self,
        config: FlowCollectorConfig,
        send_batch: BatchSender,
        *,
        max_future_skew_seconds: float = 300,
        sleep: Callable[[float], None] = time.sleep,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        self.config = config
        self.send_batch = send_batch
        self.max_future_skew_seconds = max_future_skew_seconds
        self.registry = ExporterRegistry(
            config.exporters,
            reorder_window_records=config.reorder_window_records,
            reorder_window_packets=config.reorder_window_packets,
        )
        self.dedup = DedupCache(config.dedup_cache_size)
        self.queue: queue.Queue[Pending | _Stop] = queue.Queue(maxsize=config.max_pending_flows)
        self.counters = Counters()
        self.stopping = threading.Event()
        self.shutdown_deadline: float | None = None
        self.undelivered: list[Pending] = []
        self._sleep = sleep
        self._monotonic = monotonic
        self._warned: set[str] = set()

    # -- input ---------------------------------------------------------------------------

    def handle_line(self, line: str | bytes) -> None:
        if not (line.strip() if isinstance(line, str) else line.strip()):
            return
        self.counters.add("lines_read")
        try:
            record = parse_line(line)
        except InvalidFlowRecord as exc:
            self._invalid(exc.reason, str(exc))
            return
        with self.registry.lock:
            exporter = self.registry.lookup(record.exporter_address)
            if exporter is None:
                if self.registry.refuse(record.exporter_address):
                    logger.warning(
                        "Refused flow records from %s: not a configured exporter. Add it to "
                        "[[exporters]] only if you are authorized to collect its flows.",
                        record.exporter_address,
                    )
                self.counters.add("records_unauthorized")
                return
            exporter.seen(record)
            try:
                payload = normalize_flow(
                    record, exporter.info, max_future_skew_seconds=self.max_future_skew_seconds
                )
            except InvalidFlowRecord as exc:
                exporter.counters["records_invalid"] += 1
                self._invalid(exc.reason, f"{exporter.config.id}: {exc}")
                return
            if self.dedup.seen(payload["event_uid"]):
                exporter.counters["duplicates_skipped"] += 1
                self.counters.add("duplicates_skipped")
                return
            exporter.track(record, payload["metadata"])
        self.counters.add("records_accepted")
        self.enqueue(Pending(exporter.config.id, payload))

    def enqueue(self, item: Pending) -> None:
        """Put a flow in the queue, waiting while it is full (backpressure)."""
        try:
            self.queue.put_nowait(item)
            return
        except queue.Full:
            self.counters.add("backpressure_waits")
        while True:
            try:
                self.queue.put(item, timeout=0.5)
                return
            except queue.Full:
                if self.stopping.is_set():
                    with self.counters.lock:
                        self.undelivered.append(item)
                    return

    def _invalid(self, reason: str, message: str) -> None:
        with self.counters.lock:
            self.counters.values["records_invalid"] += 1
            self.counters.invalid_by_reason[reason] += 1
        if reason not in self._warned:
            self._warned.add(reason)
            logger.warning(
                "Invalid flow record (%s): %s. Further ones are only counted.", reason, message
            )

    def replay(self, payloads: Iterable[dict[str, Any]]) -> None:
        for payload in payloads:
            self.counters.add("records_replayed")
            self.enqueue(Pending(None, payload))

    # -- output --------------------------------------------------------------------------

    def run_sender(self) -> None:
        backoff = self.config.retry_initial_seconds
        retry: list[Pending] = []
        finished = False
        while True:
            if retry:
                batch, retry = retry, []
            else:
                batch, finished = self._take_batch(finished)
                if not batch:
                    if finished:
                        return
                    continue
            leftover = self._deliver(batch)
            if not leftover:
                backoff = self.config.retry_initial_seconds
                continue
            if self._past_deadline():
                self._keep_undelivered(leftover)
                return
            retry = leftover
            self.counters.add("retries")
            self._sleep(backoff)
            backoff = min(backoff * 2, self.config.retry_max_seconds)

    def _take_batch(self, finished: bool) -> tuple[list[Pending], bool]:
        batch: list[Pending] = []
        if finished:
            return batch, True
        deadline = self._monotonic() + self.config.batch_max_wait_seconds
        while len(batch) < self.config.batch_size:
            timeout = deadline - self._monotonic()
            try:
                if timeout > 0:
                    item = self.queue.get(timeout=timeout)
                else:
                    item = self.queue.get_nowait()
            except queue.Empty:
                break
            if isinstance(item, _Stop):
                return batch, True
            batch.append(item)
        return batch, False

    def _deliver(self, batch: list[Pending]) -> list[Pending]:
        """Send one batch; return the flows that must be sent again."""
        delivery = self.send_batch([item.payload for item in batch])
        if delivery.too_large and len(batch) > 1:
            half = len(batch) // 2
            logger.warning("Gateway refused a batch of %d as too large; splitting it.", len(batch))
            return self._deliver(batch[:half]) + self._deliver(batch[half:])
        leftover: list[Pending] = []
        with self.registry.lock:
            for item, result in zip(batch, delivery.results, strict=True):
                exporter = self.registry.lookup_id(item.exporter_id)
                if result.outcome is Delivery.DELIVERED:
                    self.counters.add("published")
                    if exporter:
                        exporter.counters["published"] += 1
                elif result.outcome is Delivery.REJECTED:
                    self.counters.add("rejected_by_gateway")
                    with self.counters.lock:
                        self.counters.rejected_by_reason[result.detail[:120]] += 1
                    if exporter:
                        exporter.counters["rejected_by_gateway"] += 1
                    logger.warning(
                        "Gateway rejected flow %s: %s", item.payload.get("event_uid"), result.detail
                    )
                else:
                    leftover.append(item)
        if leftover:
            logger.warning(
                "%d of %d flows not acknowledged (%s); retrying.",
                len(leftover),
                len(batch),
                next(r.detail for r in delivery.results if r.outcome is Delivery.RETRY),
            )
        return leftover

    def _past_deadline(self) -> bool:
        return self.shutdown_deadline is not None and self._monotonic() >= self.shutdown_deadline

    def _keep_undelivered(self, leftover: list[Pending]) -> None:
        with self.counters.lock:
            self.undelivered.extend(leftover)
        while True:
            try:
                item = self.queue.get_nowait()
            except queue.Empty:
                break
            if isinstance(item, Pending):
                with self.counters.lock:
                    self.undelivered.append(item)

    def finish_input(self) -> None:
        """No more input: let the sender drain the queue, then stop."""
        self.stopping.set()
        self.shutdown_deadline = self._monotonic() + self.config.shutdown_timeout_seconds
        while True:
            try:
                self.queue.put(_Stop(), timeout=0.5)
                return
            except queue.Full:
                if self._past_deadline():
                    self._keep_undelivered([])

    def write_undelivered(self, path: Path) -> int:
        with self.counters.lock:
            items, self.undelivered = self.undelivered, []
        if not items:
            return 0
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as handle:
            for item in items:
                handle.write(json.dumps(item.payload, ensure_ascii=False) + "\n")
        self.counters.add("undelivered_written", len(items))
        return len(items)

    # -- status --------------------------------------------------------------------------

    def snapshot(self, *, goflow2: dict[str, Any] | None, state: str) -> dict[str, Any]:
        now_ns = time.time_ns()
        with self.counters.lock:
            counters = dict(sorted(self.counters.values.items()))
            invalid = dict(self.counters.invalid_by_reason)
            rejected = dict(self.counters.rejected_by_reason)
        counters["queued"] = self.queue.qsize()
        counters["dropped_by_adis"] = 0  # by design: undelivered flows are written to a file
        with self.registry.lock:
            exporters = [
                exporter.snapshot(now_ns, self.config.exporter_stale_after_seconds)
                for exporter in self.registry.exporters()
            ]
            unauthorized = dict(self.registry.unauthorized)
        per_router = (goflow2 or {}).get("per_exporter", {})
        for exporter in exporters:
            exporter["goflow2"] = per_router.get(exporter["address"], {})
        return {
            "collector": "adis-flow-collector",
            "version": __version__,
            "state": state,
            "updated": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "listen": {
                "address": str(self.config.listen.address),
                "netflow_ipfix_port": self.config.listen.netflow_port,
                "sflow_port": self.config.listen.sflow_port,
            },
            "gateway_batch_url": self.config.batch_url,
            "counters": counters,
            "invalid_by_reason": invalid,
            "rejected_by_reason": rejected,
            "goflow2": goflow2,
            "exporters": exporters,
            "unauthorized_sources": unauthorized,
            "coverage_note": COVERAGE_NOTE,
        }


def write_status(path: Path, snapshot: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def status_line(snapshot: dict[str, Any]) -> str:
    c = snapshot["counters"]
    active = sum(1 for e in snapshot["exporters"] if e["state"] == "active")
    goflow2 = (snapshot.get("goflow2") or {}).get("totals", {})
    return (
        f"exporters active {active}/{len(snapshot['exporters'])}; records "
        f"accepted {c.get('records_accepted', 0)}, published {c.get('published', 0)}, "
        f"queued {c.get('queued', 0)}, rejected {c.get('rejected_by_gateway', 0)}, "
        f"invalid {c.get('records_invalid', 0)}, duplicates {c.get('duplicates_skipped', 0)}, "
        f"unauthorized {c.get('records_unauthorized', 0)}; GoFlow2 dropped packets "
        f"{goflow2.get('packets_dropped', 0)}"
    )
