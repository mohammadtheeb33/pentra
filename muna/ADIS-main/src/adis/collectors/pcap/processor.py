"""Process a capture file: read packet headers -> aggregate flows -> send flow events.

Flows are sent as they end, so a large file is handled with bounded memory. Each flow event
is posted to the gateway on its own and counts as delivered only when the gateway confirms
it (published to Kafka, unless validated-only answers are explicitly allowed). If the gateway
or Kafka stays unavailable longer than ``give_up_after_seconds``, the run stops with
``DeliveryAborted``; running it again re-sends the flows with the same event_uids.
"""

import logging
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from adis.collectors.gateway_client import Delivery, DeliveryResult
from adis.collectors.pcap.config import PcapConfig
from adis.collectors.pcap.flows import Flow, FlowAggregator
from adis.collectors.pcap.mapping import flow_in_networks, flow_payload
from adis.collectors.pcap.packets import ReadStats, read_packets
from adis.common.schema import SecurityEvent

logger = logging.getLogger(__name__)

Sender = Callable[[dict[str, Any]], DeliveryResult]
_PROGRESS_EVERY = 1000


@dataclass
class PcapSummary:
    file: str
    read: ReadStats = field(default_factory=ReadStats)
    flows: int = 0
    outside_allowed_networks: int = 0
    delivered: int = 0
    rejected: int = 0
    topics: Counter[str] = field(default_factory=Counter)
    first_delivery: dict[str, Any] | None = None

    def __str__(self) -> str:
        read = self.read
        return (
            f"{self.file} ({read.capture_format or '?'}): packets={read.packets} "
            f"ip={read.ip_packets} non_ip={read.non_ip} malformed={read.malformed} "
            f"flows={self.flows} delivered={self.delivered} rejected={self.rejected} "
            f"outside_allowed_networks={self.outside_allowed_networks}"
        )


class DeliveryAborted(Exception):
    """The gateway or Kafka did not accept a flow for longer than the configured limit."""

    def __init__(self, summary: PcapSummary, detail: str) -> None:
        super().__init__(detail)
        self.summary = summary
        self.detail = detail


class PcapProcessor:
    def __init__(
        self,
        config: PcapConfig,
        send: Sender,
        *,
        sensor: str,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._config = config
        self._send = send
        self._sensor = sensor
        self._clock = clock
        self._sleep = sleep
        self._networks = list(config.allowed_networks)

    def process(self, path: Path, *, max_packets: int | None = None) -> PcapSummary:
        summary = PcapSummary(file=path.name)
        aggregator = FlowAggregator(
            idle_timeout=self._config.idle_timeout_seconds,
            active_timeout=self._config.active_timeout_seconds,
            max_flows=self._config.max_active_flows,
        )
        for packet in read_packets(path, summary.read, max_packets=max_packets):
            for flow in aggregator.add(packet):
                self._emit(flow, summary)
        for flow in aggregator.flush():
            self._emit(flow, summary)
        return summary

    def _emit(self, flow: Flow, summary: PcapSummary) -> None:
        summary.flows += 1
        if self._networks and not flow_in_networks(flow, self._networks):
            summary.outside_allowed_networks += 1
            return
        payload = flow_payload(
            flow,
            sensor=self._sensor,
            capture={
                "capture_mode": "offline_file",
                "capture_file": summary.file,
                "capture_format": summary.read.capture_format,
            },
            idle_timeout=self._config.idle_timeout_seconds,
            active_timeout=self._config.active_timeout_seconds,
        )
        try:
            SecurityEvent.model_validate(payload)
        except ValidationError as exc:
            summary.rejected += 1
            problems = ", ".join(sorted({str(error["type"]) for error in exc.errors()}))
            logger.warning("Skipping a flow that does not fit the ADIS schema (%s).", problems)
            return

        result = self._deliver(payload)
        if result.outcome is Delivery.RETRY:
            raise DeliveryAborted(summary, result.detail)
        if result.outcome is Delivery.REJECTED:
            summary.rejected += 1
            logger.warning("Gateway rejected a flow: %s.", result.detail.rstrip("."))
            return
        summary.delivered += 1
        if result.kafka:
            summary.topics[str(result.kafka.get("topic"))] += 1
            if summary.first_delivery is None:
                summary.first_delivery = {"event_uid": payload["event_uid"], **result.kafka}
        if summary.delivered % _PROGRESS_EVERY == 0:
            logger.info("%s: %d flows delivered so far.", summary.file, summary.delivered)

    def _deliver(self, payload: dict[str, Any]) -> DeliveryResult:
        """Send one flow, retrying while the gateway or Kafka is unavailable."""
        delay = self._config.retry_initial_seconds
        started = self._clock()
        while True:
            result = self._send(payload)
            if result.outcome is not Delivery.RETRY:
                return result
            waited = self._clock() - started
            remaining = self._config.give_up_after_seconds - waited
            if remaining <= 0:
                return result
            pause = min(delay, remaining)
            detail = result.detail.rstrip(".")
            logger.warning("A flow was not delivered (%s). Retrying in %.1fs.", detail, pause)
            self._sleep(pause)
            delay = min(delay * 2, self._config.retry_max_seconds)
