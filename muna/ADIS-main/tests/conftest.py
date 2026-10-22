import asyncio
import io
import json
import urllib.error
from collections.abc import Callable, Iterator
from contextlib import ExitStack
from dataclasses import dataclass, field
from types import SimpleNamespace
from typing import Any
from urllib.parse import urlsplit

import pytest
from aiokafka.structs import RecordMetadata, TopicPartition
from fastapi.testclient import TestClient

from adis.collectors.gateway_client import GatewayClient
from adis.common.config import Settings
from adis.gateway.examples import load_examples
from adis.gateway.main import create_app
from adis.kafka.publisher import KafkaEventPublisher
from adis.kafka.topics import TOPICS


@dataclass
class SentRecord:
    topic: str
    key: bytes | None
    value: bytes
    headers: list[tuple[str, bytes]]
    offset: int

    def json(self) -> dict[str, Any]:
        return json.loads(self.value)

    def header(self, name: str) -> str | None:
        value = dict(self.headers).get(name)
        return value.decode() if value is not None else None


@dataclass
class FakeKafka:
    """In-memory stand-in for a Kafka broker, reached through ``FakeProducer``.

    Tests change its fields to simulate failures: ``start_errors`` are raised by
    successive connection attempts, ``send_error``/``send_delay`` affect every send.
    """

    records: list[SentRecord] = field(default_factory=list)
    producers: list["FakeProducer"] = field(default_factory=list)
    start_errors: list[BaseException] = field(default_factory=list)
    start_delay: float = 0.0
    send_error: BaseException | None = None
    send_delay: float = 0.0
    metadata_error: BaseException | None = None
    existing_topics: set[str] = field(default_factory=lambda: set(TOPICS))
    broker_timestamp_ms: int = 1_760_050_000_000

    def producer_factory(self, **config: Any) -> "FakeProducer":
        producer = FakeProducer(self, config)
        self.producers.append(producer)
        return producer


class FakeProducer:
    """Implements the parts of ``aiokafka.AIOKafkaProducer`` that ADIS uses."""

    def __init__(self, kafka: FakeKafka, config: dict[str, Any]) -> None:
        self.kafka = kafka
        self.config = config
        self.started = False
        self.stopped = False
        self.client = SimpleNamespace(fetch_all_metadata=self._fetch_all_metadata)

    async def start(self) -> None:
        if self.kafka.start_delay:
            await asyncio.sleep(self.kafka.start_delay)
        if self.kafka.start_errors:
            raise self.kafka.start_errors.pop(0)
        self.started = True

    async def stop(self) -> None:
        self.stopped = True

    async def send_and_wait(
        self,
        topic: str,
        value: bytes | None = None,
        key: bytes | None = None,
        partition: int | None = None,
        timestamp_ms: int | None = None,
        headers: list[tuple[str, bytes]] | None = None,
    ) -> RecordMetadata:
        if self.kafka.send_delay:
            await asyncio.sleep(self.kafka.send_delay)
        if self.kafka.send_error is not None:
            raise self.kafka.send_error
        offset = sum(1 for record in self.kafka.records if record.topic == topic)
        self.kafka.records.append(
            SentRecord(topic, key, value or b"", list(headers or []), offset)
        )
        return RecordMetadata(
            topic=topic,
            partition=0,
            topic_partition=TopicPartition(topic, 0),
            offset=offset,
            timestamp=self.kafka.broker_timestamp_ms,
            timestamp_type=0,
            log_start_offset=0,
        )

    async def _fetch_all_metadata(self) -> SimpleNamespace:
        if self.kafka.metadata_error is not None:
            raise self.kafka.metadata_error
        return SimpleNamespace(topics=lambda: set(self.kafka.existing_topics))


@pytest.fixture(autouse=True)
def _no_real_kafka(monkeypatch: pytest.MonkeyPatch) -> None:
    # Unit tests must never reach a real broker. Tests that want Kafka inject FakeKafka
    # through make_client; integration tests pass kafka_enabled=True explicitly.
    monkeypatch.setenv("ADIS_KAFKA_ENABLED", "false")
    monkeypatch.delenv("ADIS_GATEWAY_URL", raising=False)


@pytest.fixture
def settings() -> Settings:
    # Ignore any developer .env file so tests always run against the defaults.
    return Settings(_env_file=None)


@pytest.fixture
def fake_kafka() -> FakeKafka:
    return FakeKafka()


@pytest.fixture
def make_client(fake_kafka: FakeKafka) -> Iterator[Callable[..., TestClient]]:
    """Build TestClients whose Kafka publisher talks to ``fake_kafka``."""
    with ExitStack() as stack:

        def make(**overrides: Any) -> TestClient:
            settings = Settings(_env_file=None, **overrides)
            publisher = KafkaEventPublisher(settings, producer_factory=fake_kafka.producer_factory)
            app = create_app(settings, publisher=publisher)
            return stack.enter_context(TestClient(app))

        yield make


@pytest.fixture
def client(make_client: Callable[..., TestClient]) -> TestClient:
    return make_client()


@pytest.fixture
def valid_event() -> dict[str, Any]:
    return load_examples("valid")["auth_events_failed_logon"]


GATEWAY_URL = "http://127.0.0.1:8010/api/security-event"


class _Response:
    def __init__(self, status: int, body: bytes) -> None:
        self.status = status
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_Response":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class InProcessGatewayOpener:
    """Lets GatewayClient talk to a FastAPI TestClient instead of the network."""

    def __init__(self, client: TestClient) -> None:
        self.client = client

    def __call__(self, request: Any, timeout: float) -> _Response:
        response = self.client.post(
            urlsplit(request.full_url).path,
            content=request.data,
            headers=dict(request.header_items()),
        )
        if response.status_code >= 400:
            raise urllib.error.HTTPError(
                request.full_url, response.status_code, "error", {}, io.BytesIO(response.content)
            )
        return _Response(response.status_code, response.content)


def send_through(client: TestClient) -> Callable[[dict[str, Any]], Any]:
    """GatewayClient.send that posts to ``client``'s app in-process instead of the network."""
    opener = InProcessGatewayOpener(client)
    return GatewayClient(GATEWAY_URL, timeout_seconds=15, opener=opener).send


@pytest.fixture
def gateway_send(make_client: Callable[..., TestClient]) -> Callable[..., Any]:
    """Build GatewayClient.send functions wired to the real FastAPI app and the fake Kafka."""

    def make(**client_overrides: Any) -> Callable[[dict[str, Any]], Any]:
        return send_through(make_client(**client_overrides))

    return make


@pytest.fixture
def app_sender() -> Callable[[TestClient], Callable[[dict[str, Any]], Any]]:
    """``send_through`` as a fixture, for tests that build their own app (e.g. real Kafka)."""
    return send_through
