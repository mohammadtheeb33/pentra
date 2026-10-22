"""Fakes for testing the Windows Event Log collectors without reading the real event log."""

import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from adis.collectors.checkpoint import CheckpointStore
from adis.collectors.gateway_client import Delivery, DeliveryResult
from adis.collectors.windows_auth.config import AuthCollectorConfig
from adis.collectors.windows_auth.mapping import AuthEventMapper
from adis.collectors.windows_eventlog.collector import WindowsEventLogCollector
from adis.collectors.windows_eventlog.config import CollectorConfig
from adis.collectors.windows_eventlog.parser import record_id_hint
from adis.collectors.windows_eventlog.reader import ChannelUnavailable, RawEvent
from adis.common.schema import EventCategory, SecurityEvent
from adis.kafka.topics import topic_for

LOCAL_COMPUTER = "WIN-LAB-01"  # the computer name used in every fixture

FIXTURES = Path(__file__).parent / "fixtures"
NOW = datetime(2026, 10, 9, 22, 0, tzinfo=UTC)
_EVENT_ID = re.compile(r"<EventID[^>]*>\s*(\d+)\s*</EventID>")


def fixture_xml(name: str) -> str:
    return (FIXTURES / f"{name}.xml").read_text(encoding="utf-8")


def _event_id(xml: str) -> int | None:
    match = _EVENT_ID.search(xml)
    return int(match.group(1)) if match else None


def make_event_xml(
    *,
    record_id: int,
    channel: str = "System",
    event_id: int = 7045,
    level: int = 4,
    provider: str = "Service Control Manager",
    computer: str = "WIN-LAB-01",
    time: datetime = NOW,
) -> str:
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S.%f") + "0Z"
    return (
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System>"
        f"<Provider Name='{provider}'/><EventID>{event_id}</EventID><Level>{level}</Level>"
        f"<TimeCreated SystemTime='{stamp}'/><EventRecordID>{record_id}</EventRecordID>"
        f"<Channel>{channel}</Channel><Computer>{computer}</Computer><Security/></System>"
        f"<EventData><Data Name='Detail'>record {record_id}</Data></EventData></Event>"
    )


class FakeEventLog:
    """In-memory System and Application logs implementing the EventSource protocol."""

    def __init__(self) -> None:
        channels = ("System", "Application", "Security")
        self.records: dict[str, list[tuple[int, datetime, str]]] = {name: [] for name in channels}
        self.next_id = dict.fromkeys(channels, 1)
        self.unavailable: dict[str, ChannelUnavailable] = {}
        self.reads: list[str] = []
        self.event_id_filters: list[Any] = []

    def add(
        self, channel: str = "System", *, minutes_ago: float = 0, **event: Any
    ) -> int:
        record_id = self.next_id[channel]
        self.next_id[channel] += 1
        time = NOW - timedelta(minutes=minutes_ago)
        xml = make_event_xml(record_id=record_id, channel=channel, time=time, **event)
        self.records[channel].append((record_id, time, xml))
        return record_id

    def add_raw(self, channel: str, xml: str) -> None:
        record_id = record_id_hint(xml) or self.next_id[channel]
        self.next_id[channel] = record_id + 1
        self.records[channel].append((record_id, NOW, xml))

    def clear(self, channel: str) -> None:
        self.records[channel] = []
        self.next_id[channel] = 1

    def drop_oldest(self, channel: str, count: int) -> None:
        del self.records[channel][:count]

    def _log(self, channel: str) -> list[tuple[int, datetime, str]]:
        if channel in self.unavailable:
            raise self.unavailable[channel]
        if channel not in self.records:
            reason = f"The '{channel}' log does not exist on this computer."
            raise ChannelUnavailable(channel, reason)
        return self.records[channel]

    def newest_record_id(self, channel: str) -> int | None:
        log = self._log(channel)
        return log[-1][0] if log else None

    def oldest_record_id(self, channel: str) -> int | None:
        log = self._log(channel)
        return log[0][0] if log else None

    def first_record_id_since(self, channel: str, minutes: int) -> int | None:
        cutoff = NOW - timedelta(minutes=minutes)
        return next((rid for rid, time, _ in self._log(channel) if time >= cutoff), None)

    def read_after(
        self, channel: str, record_id: int, limit: int, event_ids=None
    ) -> list[RawEvent]:
        self.reads.append(channel)
        self.event_id_filters.append(event_ids)
        newer = [
            RawEvent(xml)
            for rid, _, xml in self._log(channel)
            if rid > record_id and (not event_ids or _event_id(xml) in event_ids)
        ]
        return newer[:limit]


class FakeGateway:
    """Stands in for GatewayClient.send: validates and records payloads like the gateway would.

    ``outcomes`` scripts the next answers; once empty, every event is "published".
    """

    def __init__(self) -> None:
        self.attempts: list[dict[str, Any]] = []  # every call, including failed ones
        self.payloads: list[dict[str, Any]] = []  # only the ones that were "published"
        self.outcomes: list[DeliveryResult | BaseException] = []

    def __call__(self, payload: dict[str, Any]) -> DeliveryResult:
        SecurityEvent.model_validate(payload)
        self.attempts.append(payload)
        if self.outcomes:
            outcome = self.outcomes.pop(0)
            if isinstance(outcome, BaseException):
                raise outcome
            if outcome.outcome is not Delivery.DELIVERED:
                return outcome
        self.payloads.append(payload)
        topic = topic_for(EventCategory(payload["category"]))
        offset = len(self.payloads) - 1
        kafka = {"topic": topic, "partition": 0, "offset": offset}
        return DeliveryResult(Delivery.DELIVERED, "published to Kafka", 200, kafka)

    def sent(self, channel: str | None = None) -> list[int]:
        return [
            payload["metadata"]["windows_record_id"]
            for payload in self.payloads
            if channel is None or payload["metadata"]["windows_channel"] == channel
        ]


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def event_log() -> FakeEventLog:
    return FakeEventLog()


@pytest.fixture
def gateway() -> FakeGateway:
    return FakeGateway()


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def state_file(tmp_path: Path) -> Path:
    return tmp_path / "state" / "windows_eventlog_state.json"


@pytest.fixture
def make_collector(
    event_log: FakeEventLog, gateway: FakeGateway, clock: FakeClock, state_file: Path
) -> Callable[..., WindowsEventLogCollector]:
    def make(**overrides: Any) -> WindowsEventLogCollector:
        config = CollectorConfig(state_file=state_file, **overrides)
        store = CheckpointStore(config.state_file)
        return WindowsEventLogCollector(config, event_log, gateway, store, clock=clock)

    return make


@pytest.fixture
def make_auth_collector(
    event_log: FakeEventLog, gateway: FakeGateway, clock: FakeClock, tmp_path: Path
) -> Callable[..., WindowsEventLogCollector]:
    """Authentication collectors reading FakeEventLog's Security channel."""

    def make(*, start_from_oldest: bool = False, **overrides: Any) -> WindowsEventLogCollector:
        config = AuthCollectorConfig(state_file=tmp_path / "auth_state.json", **overrides)
        return WindowsEventLogCollector(
            config,
            event_log,
            gateway,
            CheckpointStore(config.state_file),
            mapper=AuthEventMapper(config, local_computer=LOCAL_COMPUTER),
            start_from_oldest=start_from_oldest,
            clock=clock,
        )

    return make
