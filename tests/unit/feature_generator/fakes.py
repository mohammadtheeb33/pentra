"""Test doubles for the feature generation pipeline."""

import asyncio
from collections.abc import AsyncIterator, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final, cast
from uuid import UUID

from apps.feature_generator.metrics import FeatureGeneratorMetrics
from apps.feature_generator.pipeline import FeatureGenerationPipeline
from packages.database.repositories import VectorStoreResult
from packages.events.canonical import AnyCanonicalEvent, CanonicalEvent, to_envelope
from packages.features import EventFeatureVector
from packages.kafka import Topic, serialize_envelope
from tests.unit.kafka.fakes import ConsumerRecord
from tests.unit.normalizer.fakes import FAST_RETRIES, RecordingDeadLetter, data_error

TOPIC: Final = Topic.SECURITY_EVENTS.value
GROUP: Final = "adis-feature-generator-test"
LATENESS: Final = 5.0


def record_of(
    event: CanonicalEvent | bytes | None, *, offset: int, partition: int = 0
) -> ConsumerRecord:
    """The ``adis.security.events`` record the normalizer publishes for ``event``."""
    value = (
        event
        if event is None or isinstance(event, bytes)
        else serialize_envelope(
            to_envelope(cast("AnyCanonicalEvent", event), producer="adis-normalizer")
        )
    )
    return ConsumerRecord(topic=TOPIC, partition=partition, offset=offset, value=value)


@dataclass
class MemoryFeatureStore:
    """``security_events`` as a list, ``feature_vectors`` as a dict, with real semantics.

    - ``history`` is what the normalizer stored; ``load_history`` filters it like the
      repository (host, ``timestamp > since``, ``received_at <= received_until``).
    - Vectors staged in a unit of work are committed only if the block exits normally;
      a vector id already stored is reported as existing, never overwritten.
    - ``failures`` are raised by ``store_vectors`` in order (``None``: succeed).
    - Vectors of a ``poison`` event always fail with a permanent data error.
    """

    history: list[CanonicalEvent] = field(default_factory=list)
    vectors: dict[UUID, EventFeatureVector] = field(default_factory=dict)
    failures: list[BaseException | None] = field(default_factory=list)
    history_failures: list[BaseException] = field(default_factory=list)
    poison: set[UUID] = field(default_factory=set)
    loads: list[tuple[str, datetime, datetime]] = field(default_factory=list)
    commits: int = 0

    async def load_history(
        self, host_id: str, *, since: datetime, received_until: datetime
    ) -> list[AnyCanonicalEvent]:
        self.loads.append((host_id, since, received_until))
        if self.history_failures:
            raise self.history_failures.pop(0)
        return sorted(
            (
                cast("AnyCanonicalEvent", event)
                for event in self.history
                if event.host_id == host_id
                and event.timestamp > since
                and event.received_at <= received_until
            ),
            key=lambda event: event.timestamp,
        )

    @asynccontextmanager
    async def unit_of_work(self) -> AsyncIterator["MemoryFeatureWriter"]:
        writer = MemoryFeatureWriter(self)
        yield writer
        self.vectors.update(writer.staged)
        self.commits += 1

    def features(self, event_id: UUID) -> dict[str, int | float]:
        """Stored features of the vector of ``event_id``."""
        [vector] = [vector for vector in self.vectors.values() if vector.event_id == event_id]
        return dict(vector.features)


@dataclass
class MemoryFeatureWriter:
    """The writer of one unit of work."""

    store: MemoryFeatureStore
    staged: dict[UUID, EventFeatureVector] = field(default_factory=dict)

    async def store_vectors(self, vectors: Sequence[EventFeatureVector]) -> VectorStoreResult:
        if self.store.failures:
            error = self.store.failures.pop(0)
            if error is not None:
                raise error
        if any(vector.event_id in self.store.poison for vector in vectors):
            raise data_error()
        inserted: list[UUID] = []
        existing: list[UUID] = []
        for vector in vectors:
            if vector.id in self.store.vectors or vector.id in self.staged:
                existing.append(vector.id)
            else:
                self.staged[vector.id] = vector
                inserted.append(vector.id)
        return VectorStoreResult(inserted=tuple(inserted), existing=tuple(existing))

    async def find_features(self, ids: Iterable[UUID]) -> dict[UUID, dict[str, object]]:
        return {
            vector_id: dict(self.store.vectors[vector_id].features)
            for vector_id in ids
            if vector_id in self.store.vectors
        }


@dataclass
class RecordingPublisher:
    """Records published ``(vector, trace_id)`` pairs; raises queued failures first."""

    failures: list[BaseException] = field(default_factory=list)
    published: list[tuple[EventFeatureVector, str]] = field(default_factory=list)

    async def publish(self, vectors: Sequence[tuple[EventFeatureVector, str]]) -> None:
        if self.failures:
            raise self.failures.pop(0)
        self.published.extend(vectors)

    def event_ids(self) -> list[UUID]:
        return [vector.event_id for vector, _ in self.published]


@dataclass
class FakeClock:
    """Monotonic seconds, advanced by the test."""

    now: float = 0.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class Harness:
    """A pipeline wired to in-memory collaborators."""

    store: MemoryFeatureStore = field(default_factory=MemoryFeatureStore)
    publisher: RecordingPublisher = field(default_factory=RecordingPublisher)
    dead_letter: RecordingDeadLetter = field(default_factory=RecordingDeadLetter)
    stopping: asyncio.Event = field(default_factory=asyncio.Event)
    clock: FakeClock = field(default_factory=FakeClock)
    lateness: float = LATENESS
    slack: float = 300.0
    idle_host_seconds: float = 900.0
    log_events: bool = False
    metrics: FeatureGeneratorMetrics | None = None
    lagging: set[tuple[str, int]] = field(default_factory=set)
    """Partitions whose consumer has not caught up with Kafka (unread backlog)."""

    def __post_init__(self) -> None:
        self.pipeline = FeatureGenerationPipeline(
            store=self.store,
            publisher=self.publisher,
            dead_letter=self.dead_letter,
            consumer_group=GROUP,
            retry_policy=FAST_RETRIES,
            stopping=self.stopping,
            allowed_lateness_seconds=self.lateness,
            history_slack_seconds=self.slack,
            idle_host_seconds=self.idle_host_seconds,
            log_events=self.log_events,
            metrics=self.metrics,
            clock=self.clock,
            jitter=lambda low, high: high,
            caught_up=lambda partition: partition not in self.lagging,
        )

    async def flush(self) -> object:
        """Let every partition go quiet, so all pending events are scored."""
        self.clock.advance(self.lateness)
        return await self.pipeline([])
