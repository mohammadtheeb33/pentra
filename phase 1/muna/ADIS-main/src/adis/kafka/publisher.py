"""Reusable Kafka producer for normalized security events.

``KafkaEventPublisher.publish`` returns only after the broker has acknowledged the record
(``acks="all"`` with an idempotent producer). Every other outcome raises ``PublishError``,
so an event is never dropped silently. An acknowledgement means the broker has written the
record to its log; on the single-node development broker there is no replication, so it is
not a guarantee against losing that broker's disk.
"""

import asyncio
import logging
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol
from uuid import UUID

from aiokafka import AIOKafkaProducer
from aiokafka.errors import (
    KafkaConnectionError,
    KafkaError,
    KafkaTimeoutError,
    UnknownTopicOrPartitionError,
)

from adis.common.config import Settings
from adis.common.schema import NormalizedSecurityEvent
from adis.kafka.records import event_headers, event_key, event_value
from adis.kafka.topics import TOPICS, topic_for

logger = logging.getLogger(__name__)

# The producer's own request timeout fires first and gives a precise error; this margin
# only matters if the client library itself hangs.
_TIMEOUT_MARGIN_SECONDS = 1.0
_STOP_TIMEOUT_SECONDS = 5.0


@dataclass(frozen=True)
class DeliveryReceipt:
    """Where Kafka stored an event, as reported in the broker's acknowledgement."""

    topic: str
    partition: int
    offset: int
    timestamp: datetime | None


@dataclass(frozen=True)
class BrokerHealth:
    ok: bool
    detail: str


class PublishFailure(StrEnum):
    UNAVAILABLE = "kafka_unavailable"
    TIMEOUT = "kafka_timeout"
    TOPIC_MISSING = "kafka_topic_missing"
    REJECTED = "kafka_publish_failed"


class PublishError(Exception):
    """Kafka did not acknowledge an event.

    ``outcome_unknown`` is True when the record may still have been written (for example
    when the acknowledgement timed out). The sender should then retry with the same
    ``event_uid`` so a duplicate can be recognised downstream.
    """

    def __init__(
        self,
        failure: PublishFailure,
        message: str,
        *,
        event_uid: UUID | None = None,
        outcome_unknown: bool = False,
    ) -> None:
        super().__init__(message)
        self.failure = failure
        self.message = message
        self.event_uid = event_uid
        self.outcome_unknown = outcome_unknown


class EventPublisher(Protocol):
    """What the gateway needs from a publisher. ``KafkaEventPublisher`` implements it."""

    async def start(self) -> None: ...

    async def close(self) -> None: ...

    async def publish(self, event: NormalizedSecurityEvent) -> DeliveryReceipt: ...

    async def check(self) -> BrokerHealth: ...


class KafkaEventPublisher:
    """Publishes events to their category's topic and waits for the broker's acknowledgement.

    The connection is made lazily: if Kafka is down when the gateway starts, the gateway
    still runs, publishing fails with ``PublishError``, and the next publish after
    ``kafka_reconnect_backoff_seconds`` tries to connect again.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        producer_factory: Callable[..., Any] = AIOKafkaProducer,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings
        self._producer_factory = producer_factory
        self._clock = clock
        self._producer: Any = None
        self._lock = asyncio.Lock()
        self._next_attempt = 0.0

    @property
    def _servers(self) -> str:
        return self._settings.kafka_bootstrap_servers

    def producer_config(self) -> dict[str, Any]:
        return {
            "bootstrap_servers": self._servers,
            "client_id": self._settings.kafka_client_id,
            "acks": "all",
            "enable_idempotence": True,
            "request_timeout_ms": int(self._settings.kafka_publish_timeout_seconds * 1000),
        }

    async def start(self) -> None:
        """Connect early. If Kafka is unreachable this only logs; publish() retries."""
        try:
            await self._connected_producer()
        except PublishError as exc:
            logger.warning("%s The gateway is running; publishing will retry.", exc.message)

    async def close(self) -> None:
        """Flush anything still buffered and disconnect."""
        producer, self._producer = self._producer, None
        if producer is None:
            return
        try:
            await asyncio.wait_for(producer.stop(), timeout=_STOP_TIMEOUT_SECONDS)
        except (KafkaError, OSError, TimeoutError) as exc:
            logger.warning("Kafka producer did not stop cleanly (%s).", describe_error(exc))

    async def publish(self, event: NormalizedSecurityEvent) -> DeliveryReceipt:
        """Send ``event`` to its topic and return once the broker has acknowledged it."""
        topic = topic_for(event.category)
        try:
            producer = await self._connected_producer()
        except PublishError as exc:
            raise PublishError(
                exc.failure, f"{exc.message} The event was not written.", event_uid=event.event_uid
            ) from exc
        timeout = self._settings.kafka_publish_timeout_seconds
        try:
            metadata = await asyncio.wait_for(
                producer.send_and_wait(
                    topic,
                    value=event_value(event),
                    key=event_key(event),
                    headers=event_headers(event),
                ),
                timeout=timeout + _TIMEOUT_MARGIN_SECONDS,
            )
        except UnknownTopicOrPartitionError as exc:
            raise PublishError(
                PublishFailure.TOPIC_MISSING,
                f"Kafka did not report topic '{topic}' within {timeout:g}s. Create the ADIS "
                f"topics and check that the broker at {self._servers} is reachable. "
                "The event was not written.",
                event_uid=event.event_uid,
            ) from exc
        except (TimeoutError, KafkaTimeoutError) as exc:
            raise PublishError(
                PublishFailure.TIMEOUT,
                f"Kafka did not acknowledge the event within {timeout:g}s. It may or may not "
                "have been written; retry with the same event_uid.",
                event_uid=event.event_uid,
                outcome_unknown=True,
            ) from exc
        except KafkaConnectionError as exc:
            raise PublishError(
                PublishFailure.UNAVAILABLE,
                f"Lost the connection to Kafka at {self._servers} before it acknowledged the "
                f"event ({describe_error(exc)}). It may or may not have been written; retry with "
                "the same event_uid.",
                event_uid=event.event_uid,
                outcome_unknown=True,
            ) from exc
        except KafkaError as exc:
            raise PublishError(
                PublishFailure.REJECTED,
                f"Kafka rejected the event ({describe_error(exc)}).",
                event_uid=event.event_uid,
            ) from exc

        return DeliveryReceipt(
            topic=metadata.topic,
            partition=metadata.partition,
            offset=metadata.offset,
            timestamp=_from_millis(metadata.timestamp),
        )

    async def check(self) -> BrokerHealth:
        """Report whether the broker answers and all ADIS topics exist."""
        try:
            producer = await self._connected_producer()
        except PublishError as exc:
            return BrokerHealth(False, exc.message)
        try:
            cluster = await asyncio.wait_for(
                producer.client.fetch_all_metadata(),
                timeout=self._settings.kafka_connect_timeout_seconds,
            )
        except (KafkaError, OSError, TimeoutError) as exc:
            return BrokerHealth(
                False,
                f"Kafka at {self._servers} did not answer a metadata request "
                f"({describe_error(exc)}).",
            )
        existing = cluster.topics()
        missing = [topic for topic in TOPICS if topic not in existing]
        if missing:
            return BrokerHealth(
                False,
                f"Connected to Kafka at {self._servers}, but these topics are missing: "
                f"{', '.join(missing)}.",
            )
        return BrokerHealth(
            True, f"Connected to Kafka at {self._servers}; topics present: {', '.join(TOPICS)}."
        )

    async def _connected_producer(self) -> Any:
        if self._producer is not None:
            return self._producer
        async with self._lock:
            if self._producer is not None:
                return self._producer
            wait = self._next_attempt - self._clock()
            if wait > 0:
                raise PublishError(
                    PublishFailure.UNAVAILABLE,
                    f"Kafka at {self._servers} is unreachable; the next connection attempt is "
                    f"in {wait:.1f}s.",
                )
            producer = self._producer_factory(**self.producer_config())
            try:
                await asyncio.wait_for(
                    producer.start(), timeout=self._settings.kafka_connect_timeout_seconds
                )
            except (KafkaError, OSError, TimeoutError) as exc:
                self._next_attempt = self._clock() + self._settings.kafka_reconnect_backoff_seconds
                await _stop_quietly(producer)
                raise PublishError(
                    PublishFailure.UNAVAILABLE,
                    f"Cannot connect to Kafka at {self._servers} ({describe_error(exc)}).",
                ) from exc
            self._producer = producer
            logger.info("Connected to Kafka at %s.", self._servers)
            return producer


async def _stop_quietly(producer: Any) -> None:
    """Clean up a producer that failed to start without hiding the original error."""
    try:
        await asyncio.wait_for(producer.stop(), timeout=_STOP_TIMEOUT_SECONDS)
    except Exception:
        logger.debug("Ignoring an error while discarding a Kafka producer.", exc_info=True)


def describe_error(exc: BaseException) -> str:
    """Short one-line description; aiokafka errors already start with their class name."""
    name = type(exc).__name__
    text = str(exc).strip()
    if not text or text == name:
        description = name
    elif text.startswith(name):
        description = text
    else:
        description = f"{name}: {text}"
    return description if len(description) <= 200 else description[:197] + "..."


def _from_millis(millis: int | None) -> datetime | None:
    if millis is None or millis < 0:
        return None
    return datetime.fromtimestamp(millis / 1000, tz=UTC)
