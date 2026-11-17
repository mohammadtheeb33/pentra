"""Publication of feature vectors to ``adis.features``."""

import asyncio
from collections.abc import Sequence
from typing import Protocol

from packages.features import EventFeatureVector
from packages.features.window_record import EntityWindowVector
from packages.kafka import FEATURE_VECTORS_TOPIC, KafkaProducer
from packages.kafka.topics import FEATURE_WINDOWS_TOPIC


class FeatureVectorPublisher(Protocol):
    """Durably publishes feature vectors, or raises."""

    async def publish(self, vectors: Sequence[tuple[EventFeatureVector, str]]) -> None:
        """Publish ``(vector, trace_id)`` pairs and wait for the broker acknowledgements."""
        ...


class KafkaFeatureVectorPublisher:
    """Publishes feature vectors in ``EventEnvelope`` form.

    - Records are keyed by ``host_id``, so a host's vectors stay in order within a
      partition, and continue the trace of the event they were computed for.
    - ``publish`` returns once the broker acknowledged every record (``acks=all``). It
      raises ``TimeoutError`` after ``timeout_seconds``, or the publish failures (an
      ``ExceptionGroup`` of ``PublishError``) otherwise.
    """

    def __init__(
        self, producer: KafkaProducer, *, producer_name: str, timeout_seconds: float
    ) -> None:
        self._producer = producer
        self._producer_name = producer_name
        self._timeout_seconds = timeout_seconds

    async def publish(self, vectors: Sequence[tuple[EventFeatureVector, str]]) -> None:
        """Publish ``vectors`` concurrently so the producer can batch them."""
        if not vectors:
            return
        async with asyncio.timeout(self._timeout_seconds), asyncio.TaskGroup() as group:
            for vector, trace_id in vectors:
                group.create_task(
                    self._producer.publish(
                        FEATURE_VECTORS_TOPIC,
                        vector.to_envelope(producer=self._producer_name, trace_id=trace_id),
                        key=vector.host_id,
                    )
                )


class WindowVectorPublisher(Protocol):
    """Durably publishes entity window vectors, or raises."""

    async def publish(self, vectors: Sequence[EntityWindowVector]) -> None:
        """Publish ``vectors`` and wait for the broker acknowledgements."""
        ...


class KafkaWindowVectorPublisher:
    """Publishes entity window vectors to ``adis.features.windows``, keyed by entity.

    Each vector starts its own trace (its id): a window summarizes many events.
    """

    def __init__(
        self, producer: KafkaProducer, *, producer_name: str, timeout_seconds: float
    ) -> None:
        self._producer = producer
        self._producer_name = producer_name
        self._timeout_seconds = timeout_seconds

    async def publish(self, vectors: Sequence[EntityWindowVector]) -> None:
        """Publish ``vectors`` concurrently so the producer can batch them."""
        if not vectors:
            return
        async with asyncio.timeout(self._timeout_seconds), asyncio.TaskGroup() as group:
            for vector in vectors:
                group.create_task(
                    self._producer.publish(
                        FEATURE_WINDOWS_TOPIC,
                        vector.to_envelope(producer=self._producer_name, trace_id=vector.id.hex),
                        key=vector.host_id,
                    )
                )
