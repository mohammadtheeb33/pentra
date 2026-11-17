"""Test doubles for the feature generation pipeline."""

import asyncio
from collections.abc import AsyncIterator, Iterable, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Final, Literal, cast
from uuid import UUID

from apps.feature_generator.metrics import FeatureGeneratorMetrics
from apps.feature_generator.pipeline import FeatureGenerationPipeline
from packages.database.repositories import NetworkScope, StateGap, VectorStoreResult
from packages.events.canonical import AnyCanonicalEvent, CanonicalEvent, to_envelope
from packages.features import EventFeatureVector
from packages.features.entity import EntityScope, entity_address
from packages.features.window_record import EntityWindowVector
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
      repository (host, network scope, ``timestamp > since``, ``received_at <=
      received_until``). An event's network is its agent's in ``agent_networks``, as
      trigger ``assign_event_network`` stores it; ``networks`` records each stored
      vector's network.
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
    agent_networks: dict[str, UUID] = field(default_factory=dict)
    networks: dict[UUID, UUID | None] = field(default_factory=dict)
    scopes: list[NetworkScope] = field(default_factory=list)
    incomplete: dict[UUID, dict[str, int]] = field(default_factory=dict)
    gaps: dict[UUID, StateGap] = field(default_factory=dict)
    windows: dict[UUID, EntityWindowVector] = field(default_factory=dict)

    async def record_gaps(self, gaps: Sequence[StateGap]) -> None:
        for gap in gaps:
            self.gaps[gap.id] = gap

    def network_of(self, event: CanonicalEvent) -> UUID | None:
        """The network the database stores ``event`` under."""
        return None if event.agent_id is None else self.agent_networks.get(event.agent_id)

    async def load_history(
        self, host_id: str, *, scope: NetworkScope, since: datetime, received_until: datetime
    ) -> list[AnyCanonicalEvent]:
        self.loads.append((host_id, since, received_until))
        self.scopes.append(scope)
        if self.history_failures:
            raise self.history_failures.pop(0)
        address = entity_address(host_id)

        def mine(event: CanonicalEvent) -> bool:
            if address is not None and scope.network_id is not None:  # an entity's history
                return address in (getattr(event, "src_ip", None), getattr(event, "dst_ip", None))
            return event.host_id == host_id

        return sorted(
            (
                cast("AnyCanonicalEvent", event)
                for event in self.history
                if mine(event)
                and self.network_of(event) == scope.network_id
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
        self.windows.update(writer.staged_windows)
        self.networks.update(writer.staged_networks)
        self.incomplete.update(writer.staged_incomplete)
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
    staged_networks: dict[UUID, UUID | None] = field(default_factory=dict)
    staged_incomplete: dict[UUID, dict[str, int]] = field(default_factory=dict)
    staged_windows: dict[UUID, EntityWindowVector] = field(default_factory=dict)

    async def store_windows(self, vectors: Sequence[EntityWindowVector]) -> VectorStoreResult:
        if self.store.failures:
            error = self.store.failures.pop(0)
            if error is not None:
                raise error
        inserted: list[UUID] = []
        existing: list[UUID] = []
        for vector in vectors:
            if vector.id in self.store.windows or vector.id in self.staged_windows:
                existing.append(vector.id)
            else:
                self.staged_windows[vector.id] = vector
                inserted.append(vector.id)
        return VectorStoreResult(inserted=tuple(inserted), existing=tuple(existing))

    async def store_vectors(
        self,
        vectors: Sequence[EventFeatureVector],
        networks: Mapping[UUID, UUID | None],
        incomplete: Mapping[UUID, Mapping[str, int]],
    ) -> VectorStoreResult:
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
                self.staged_networks[vector.id] = networks.get(vector.id)
                if vector.id in incomplete:
                    self.staged_incomplete[vector.id] = dict(incomplete[vector.id])
                inserted.append(vector.id)
        return VectorStoreResult(inserted=tuple(inserted), existing=tuple(existing))

    async def find_features(self, ids: Iterable[UUID]) -> dict[UUID, dict[str, object]]:
        stored: dict[UUID, EventFeatureVector | EntityWindowVector] = {
            **self.store.vectors,
            **self.store.windows,
        }
        return {
            vector_id: dict(stored[vector_id].features) for vector_id in ids if vector_id in stored
        }


@dataclass
class RecordingWindowPublisher:
    """Records published window vectors; raises queued failures first."""

    failures: list[BaseException] = field(default_factory=list)
    published: list[EntityWindowVector] = field(default_factory=list)

    async def publish(self, vectors: Sequence[EntityWindowVector]) -> None:
        if self.failures:
            raise self.failures.pop(0)
        self.published.extend(vectors)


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
    networks: "MemoryNetworkLookup | None" = None
    scopes: "MemoryScopeLookup | None" = None
    unscoped_policy: Literal["lab", "reject"] = "lab"
    state_max_records: int | None = None
    network_max_records: int | None = None
    global_max_records: int | None = None
    max_scopes: int | None = None
    entity_cadence: Literal["event", "tick", "both"] = "event"
    entity_tick_seconds: float = 60.0
    entity_max_records: int | None = None
    window_publisher: "RecordingWindowPublisher" = field(
        default_factory=lambda: RecordingWindowPublisher()
    )
    profiles: object = None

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
            networks=self.networks,
            scopes=self.scopes,
            unscoped_policy=self.unscoped_policy,
            state_max_records=self.state_max_records,
            network_max_records=self.network_max_records,
            global_max_records=self.global_max_records,
            max_scopes=self.max_scopes,
            entity_cadence=self.entity_cadence,
            entity_tick_seconds=self.entity_tick_seconds,
            entity_max_records=self.entity_max_records,
            window_publisher=self.window_publisher,
            profiles=self.profiles,  # type: ignore[arg-type]
        )

    async def flush(self) -> object:
        """Let every partition go quiet, so all pending events are scored."""
        self.clock.advance(self.lateness)
        return await self.pipeline([])


@dataclass
class MemoryNetworkLookup:
    """:class:`~packages.workspaces.networks.NetworkLookup` over the store's bindings."""

    store: MemoryFeatureStore
    calls: list[frozenset[UUID]] = field(default_factory=list)
    failures: list[BaseException] = field(default_factory=list)

    async def networks(self, agent_ids: Iterable[UUID]) -> Mapping[UUID, UUID | None]:
        wanted = frozenset(agent_ids)
        self.calls.append(wanted)
        if self.failures:
            raise self.failures.pop(0)
        return {agent: self.store.agent_networks.get(str(agent)) for agent in wanted}


@dataclass
class MemoryScopeLookup:
    """:class:`~packages.workspaces.networks.ScopeLookup`: entity-scoped networks by ranges."""

    entity: dict[UUID, EntityScope] = field(default_factory=dict)

    async def scopes(self, network_ids: Iterable[UUID]) -> Mapping[UUID, EntityScope | None]:
        return {network: self.entity.get(network) for network in network_ids}
