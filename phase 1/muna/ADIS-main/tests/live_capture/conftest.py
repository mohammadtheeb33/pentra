"""Simulated capture for testing the live collector without Npcap or a real interface."""

from collections import deque
from collections.abc import Callable
from typing import Any

import pytest

from adis.collectors.gateway_client import Delivery, DeliveryResult
from adis.collectors.livecapture.collector import LiveFlowCollector
from adis.collectors.livecapture.config import LiveCaptureConfig
from adis.collectors.livecapture.source import CaptureStats
from adis.collectors.pcap.packets import PacketMeta
from adis.common.schema import SecurityEvent

BASE_NS = 1_790_000_000 * 1_000_000_000
INTERFACE = "Lab Adapter"
SENSOR = "adis-lab-sensor"
RETRY = DeliveryResult(Delivery.RETRY, "HTTP 503 kafka_unavailable", 503)


def meta(
    at: float,
    *,
    src: str = "192.0.2.10",
    dst: str = "198.51.100.20",
    sport: int = 50000,
    dport: int = 443,
    protocol: int = 6,
    size: int = 100,
) -> PacketMeta:
    return PacketMeta(
        timestamp_ns=BASE_NS + int(at * 1_000_000_000),
        ip_version=4,
        src_ip=src,
        dst_ip=dst,
        protocol=protocol,
        src_port=sport,
        dst_port=dport,
        ip_length=size,
        wire_length=size + 14,
        tcp_flags=0x18 if protocol == 6 else None,
    )


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now

    def wall_ns(self) -> int:
        return BASE_NS + int(self.now * 1_000_000_000)

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class FakeSource:
    """Delivers scheduled packets as the fake clock reaches their time; waiting moves time."""

    def __init__(self, clock: FakeClock, schedule: list[tuple[float, Any]]) -> None:
        self.clock = clock
        self.schedule = deque(sorted(schedule, key=lambda item: item[0]))
        self.stats = CaptureStats()
        self.error: str | None = None
        self.fail_on_start: Exception | None = None
        self.started = False
        self.stopped = False

    def start(self) -> None:
        if self.fail_on_start is not None:
            raise self.fail_on_start
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    def get(self, timeout: float) -> PacketMeta | None:
        if self.schedule and self.schedule[0][0] <= self.clock.now:
            _, item = self.schedule.popleft()
            if isinstance(item, BaseException):
                raise item
            self.stats.captured += 1
            self.stats.ip_packets += 1
            return item
        if timeout > 0:
            gap = self.schedule[0][0] - self.clock.now if self.schedule else timeout
            self.clock.now += min(timeout, gap)
        return None


class RecordingSender:
    def __init__(self, outcomes: list[DeliveryResult] | None = None, *, always: Any = None):
        self.payloads: list[dict[str, Any]] = []
        self.outcomes = list(outcomes or [])
        self.always = always

    def __call__(self, payload: dict[str, Any]) -> DeliveryResult:
        SecurityEvent.model_validate(payload)
        self.payloads.append(payload)
        if self.always is not None:
            return self.always
        if self.outcomes:
            return self.outcomes.pop(0)
        offset = len(self.payloads) - 1
        kafka = {"topic": "network_flows", "partition": 0, "offset": offset}
        return DeliveryResult(Delivery.DELIVERED, "published to Kafka", 200, kafka)


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def make_live(clock: FakeClock, tmp_path) -> Callable[..., tuple[LiveFlowCollector, FakeSource]]:
    def make(schedule, send=None, **settings: Any) -> tuple[LiveFlowCollector, FakeSource]:
        source = FakeSource(clock, schedule)
        config = LiveCaptureConfig(**settings)
        collector = LiveFlowCollector(
            config,
            source,
            send if send is not None else RecordingSender(),
            sensor=SENSOR,
            interface_name=INTERFACE,
            status_file=tmp_path / "status.json",
            clock=clock,
            wall_ns=clock.wall_ns,
            sleep=clock.sleep,
        )
        return collector, source

    return make
