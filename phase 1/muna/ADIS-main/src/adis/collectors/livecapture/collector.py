"""Live capture loop: packet metadata -> flows -> gateway, with status reporting.

The capture runs in a background thread (see source.py); this loop aggregates packets with the
same FlowAggregator as offline PCAP processing, ends quiet flows on the clock, and sends each
finished flow to the gateway. If the gateway or Kafka is unavailable, finished flows wait in a
bounded queue and are retried; if that lasts longer than ``give_up_after_seconds`` the capture
stops and the number of undelivered flows is reported. Nothing is dropped without being counted.
"""

import json
import logging
import os
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from pydantic import ValidationError

from adis.collectors.gateway_client import Delivery, DeliveryResult
from adis.collectors.livecapture.config import LiveCaptureConfig
from adis.collectors.livecapture.source import CaptureStats
from adis.collectors.pcap.flows import Flow, FlowAggregator
from adis.collectors.pcap.mapping import LIVE_SOURCE, flow_in_networks, flow_payload
from adis.collectors.pcap.packets import PacketMeta
from adis.common.schema import SecurityEvent

logger = logging.getLogger(__name__)

Sender = Callable[[dict[str, Any]], DeliveryResult]
_DRAIN_BATCH = 500
_SEND_BUDGET = 200


class PacketSource(Protocol):
    stats: CaptureStats

    @property
    def error(self) -> str | None: ...

    def start(self) -> None: ...

    def get(self, timeout: float) -> PacketMeta | None: ...

    def stop(self) -> None: ...


@dataclass
class LiveSummary:
    interface: str
    started_at: str = ""
    state: str = "starting"
    stop_reason: str = ""
    elapsed_seconds: float = 0.0
    duration_seconds: float = 0.0
    active_flows: int = 0
    flows: int = 0
    delivered: int = 0
    rejected: int = 0
    outside_allowed_networks: int = 0
    pending: int = 0
    dropped_flows: int = 0
    undelivered: int = 0
    topics: Counter[str] = field(default_factory=Counter)
    first_delivery: dict[str, Any] | None = None
    last_error: str | None = None
    capture: CaptureStats = field(default_factory=CaptureStats)

    def status_line(self) -> str:
        c = self.capture
        return (
            f"{self.state}: {self.elapsed_seconds:.0f}s/{self.duration_seconds:g}s | frames "
            f"{c.captured} (IP {c.ip_packets}, not local {c.not_local}, non-IP {c.non_ip}, "
            f"malformed {c.malformed}, queue drops {c.queue_drops}) | active flows "
            f"{self.active_flows} | flows delivered {self.delivered}, pending {self.pending}, "
            f"rejected {self.rejected}, dropped {self.dropped_flows}"
        )

    def as_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["topics"] = dict(self.topics)
        data["updated_at"] = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        return data


class LiveFlowCollector:
    def __init__(
        self,
        config: LiveCaptureConfig,
        source: PacketSource,
        send: Sender,
        *,
        sensor: str,
        interface_name: str,
        snaplen_applied: Callable[[], bool] = lambda: True,
        status_file: Path | None = None,
        clock: Callable[[], float] = time.monotonic,
        wall_ns: Callable[[], int] = time.time_ns,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._config = config
        self._source = source
        self._send = send
        self._sensor = sensor
        self._snaplen_applied = snaplen_applied
        self._status_file = status_file
        self._clock = clock
        self._wall_ns = wall_ns
        self._sleep = sleep
        self._aggregator = FlowAggregator(
            idle_timeout=config.idle_timeout_seconds,
            active_timeout=config.active_timeout_seconds,
            max_flows=config.max_active_flows,
        )
        self._networks = list(config.allowed_networks)
        self._pending: deque[Flow] = deque()
        self._retry_at = 0.0
        self._retry_delay = config.retry_initial_seconds
        self._down_since: float | None = None
        self._gave_up = False
        self._capture_context = {
            "capture_mode": "live_interface",
            "capture_interface": interface_name,
            "promiscuous": config.promiscuous,
        }
        self.summary = LiveSummary(interface=interface_name, capture=source.stats)

    def run(
        self,
        *,
        duration: float,
        max_packets: int | None = None,
        stop: threading.Event | None = None,
    ) -> LiveSummary:
        summary = self.summary
        summary.duration_seconds = duration
        self._source.start()
        self._capture_context["snaplen"] = (
            self._config.snaplen if self._snaplen_applied() else "full packet"
        )
        summary.started_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        summary.state = "capturing"
        started = self._clock()
        next_tick = started + 1.0
        next_status = started + self._config.status_interval_seconds
        reason = "duration_reached"
        self._report(started)
        try:
            while True:
                now = self._clock()
                remaining = duration - (now - started)
                if remaining <= 0:
                    break
                if stop is not None and stop.is_set():
                    reason = "stopped"
                    break
                if max_packets and self._source.stats.ip_packets >= max_packets:
                    reason = "max_packets"
                    break
                if self._source.error:
                    reason = "capture_error"
                    summary.last_error = self._source.error
                    break
                if self._gave_up:
                    reason = "gateway_unavailable"
                    break

                packet = self._source.get(timeout=min(0.2, remaining))
                if packet is not None:
                    self._aggregate(packet)
                    for _ in range(_DRAIN_BATCH):
                        packet = self._source.get(timeout=0)
                        if packet is None:
                            break
                        self._aggregate(packet)
                now = self._clock()
                if now >= next_tick:
                    self._queue_flows(self._aggregator.advance(self._wall_ns()))
                    next_tick = now + 1.0
                self._deliver(now, budget=_SEND_BUDGET)
                if now >= next_status:
                    self._report(started)
                    next_status = now + self._config.status_interval_seconds
        except KeyboardInterrupt:
            reason = "interrupted"
            logger.info("Ctrl+C received: stopping the capture and sending the open flows.")
        finally:
            self._source.stop()
            summary.state = "finishing"
            while (packet := self._source.get(timeout=0)) is not None:
                self._aggregate(packet)
            self._queue_flows(self._aggregator.flush("capture_stopped"))
            self._deliver_remaining()
            summary.stop_reason = reason
            summary.undelivered = len(self._pending)
            summary.state = "stopped"
            self._report(started)
        return summary

    def _aggregate(self, packet: PacketMeta) -> None:
        self._queue_flows(self._aggregator.add(packet))

    def _queue_flows(self, flows: list[Flow]) -> None:
        for flow in flows:
            self.summary.flows += 1
            if self._networks and not flow_in_networks(flow, self._networks):
                self.summary.outside_allowed_networks += 1
                continue
            self._pending.append(flow)
            if len(self._pending) > self._config.max_pending_flows:
                self._pending.popleft()
                self.summary.dropped_flows += 1
                if self.summary.dropped_flows in (1, 100) or self.summary.dropped_flows % 1000 == 0:
                    logger.warning(
                        "The gateway is not keeping up: %d finished flows dropped so far "
                        "(max_pending_flows=%d).",
                        self.summary.dropped_flows,
                        self._config.max_pending_flows,
                    )

    def _deliver(self, now: float, *, budget: int) -> None:
        if now < self._retry_at:
            return
        sent = 0
        while self._pending and sent < budget:
            payload = flow_payload(
                self._pending[0],
                sensor=self._sensor,
                capture=self._capture_context,
                idle_timeout=self._config.idle_timeout_seconds,
                active_timeout=self._config.active_timeout_seconds,
                source=LIVE_SOURCE,
            )
            try:
                SecurityEvent.model_validate(payload)
            except ValidationError as exc:
                self._pending.popleft()
                self.summary.rejected += 1
                problems = ", ".join(sorted({str(e["type"]) for e in exc.errors()}))
                logger.warning("Skipping a flow that does not fit the ADIS schema (%s).", problems)
                continue
            result = self._send(payload)
            if result.outcome is Delivery.RETRY:
                self._down_since = self._down_since if self._down_since is not None else now
                self.summary.last_error = result.detail
                if now - self._down_since >= self._config.give_up_after_seconds:
                    self._gave_up = True
                    logger.error(
                        "The gateway has not accepted flows for %gs (%s).",
                        now - self._down_since,
                        result.detail.rstrip("."),
                    )
                    return
                self._retry_at = now + self._retry_delay
                logger.warning(
                    "Flow not delivered (%s); %d waiting, retrying in %gs.",
                    result.detail.rstrip("."),
                    len(self._pending),
                    self._retry_delay,
                )
                self._retry_delay = min(self._retry_delay * 2, self._config.retry_max_seconds)
                return
            self._pending.popleft()
            self._down_since = None
            self._retry_delay = self._config.retry_initial_seconds
            sent += 1
            if result.outcome is Delivery.REJECTED:
                self.summary.rejected += 1
                logger.warning("Gateway rejected a flow: %s.", result.detail.rstrip("."))
                continue
            self.summary.delivered += 1
            if result.kafka:
                self.summary.topics[str(result.kafka.get("topic"))] += 1
                if self.summary.first_delivery is None:
                    first = {"event_uid": payload["event_uid"], **result.kafka}
                    self.summary.first_delivery = first

    def _deliver_remaining(self) -> None:
        if self._pending:
            logger.info("Sending %d remaining flows...", len(self._pending))
        while self._pending and not self._gave_up:
            now = self._clock()
            if now < self._retry_at:
                self._sleep(min(self._retry_at - now, 1.0))
                continue
            self._deliver(now, budget=len(self._pending))

    def _report(self, started: float) -> None:
        summary = self.summary
        summary.elapsed_seconds = min(self._clock() - started, summary.duration_seconds)
        summary.active_flows = self._aggregator.active_flows
        summary.pending = len(self._pending)
        logger.info("%s", summary.status_line())
        if self._status_file is None:
            return
        try:
            self._status_file.parent.mkdir(parents=True, exist_ok=True)
            temporary = self._status_file.with_name(self._status_file.name + ".tmp")
            temporary.write_text(json.dumps(summary.as_dict(), indent=2), encoding="utf-8")
            os.replace(temporary, self._status_file)
        except OSError as exc:
            logger.debug("Could not write the status file %s: %s", self._status_file, exc)
