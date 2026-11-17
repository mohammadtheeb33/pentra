"""Streaming feature generation: one exact, deterministic vector per event.

For each poll (and, when nothing arrives, once per poll timeout):

1. **Accept** each record of ``adis.security.events``. An invalid record is
   dead-lettered. An event without a ``host_id`` gets no vector (host features need a
   host). Each event's network is resolved from its agent (one lookup per batch,
   :mod:`packages.workspaces.networks`); detection state is keyed by
   ``(network_id, host_id)``, so two networks reporting the same host never share
   history. An event of no network joins the lab scope, or is dead-lettered as
   ``NetworkIdentityMissingError`` when unscoped events are refused. Other events join
   their host's rolling state and wait as *pending*. In a network whose scope is per
   *entity* (Step 2.19, :mod:`packages.features.entity`), a flow is first oriented (a
   reply record is counted and left out: its request already counts) and keyed by its
   internal endpoints instead of the reporting host: the vector is the initiator's (or,
   for an inbound flow, the internal responder's), and an internal responder's state
   sees the flow too. A flow with no internal endpoint is counted and gets no vector.
   With the ``tick`` (or ``both``) cadence (Step 2.20), each internal endpoint also holds
   the flow, reply records included, for its feature set 5.0 windows
   (:mod:`apps.feature_generator.windows`); with ``tick`` the flow gets no per-event vector.
2. **Release** the pending events that are due. A partition carries its hosts' events
   roughly in ``received_at`` order. An event is due once its partition has delivered an
   event received ``allowed_lateness`` after it (the watermark), or once the partition
   has delivered nothing for that long *and* the consumer has no unread backlog on it.
   Waiting lets events that arrive slightly out of order still count for the events
   received after them; a partition that is merely crowded out of polls by a backlog
   elsewhere is never mistaken for a quiet one.
3. **Score** the due events of each host in ``received_at`` order with its
   :class:`~packages.features.HostFeatureState`. A host without state (first seen, or
   after a restart, a rebalance or a long idle period) is warmed from
   ``security_events``; a host whose retained history is too short for an older event is
   backfilled from it. Vectors are never computed from partial history.
4. **Store and publish** in one database transaction: insert the vectors (skipping those
   already stored), compare the stored ones with their recomputation (a difference is a
   *conflict*: counted and logged, the stored vector kept), publish the new ones to
   ``adis.features``, then commit. A stored row therefore implies a published vector.
   Entity window ticks that became due are then closed, stored and published to
   ``adis.features.windows`` in a transaction of their own.
5. **Commit** Kafka offsets only up to each partition's first pending event (and the first
   record an open tick still needs), so a crash
   or a rebalance redelivers every event not yet scored. Recomputing a vector gives the
   same id and values, so redeliveries are harmless.

**Bounded state** (docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.10-c). Each scope's state holds
at most ``state_max_records`` events; a full state drops new events' details (overflow,
journaled as a gap) and the vectors whose windows may miss one are stored **incomplete**
with the scope's exact one-minute ingest counters, which every event updates before its
details are kept or dropped. A gap closes when compaction passes every dropped event, or
when an overflowed state without pending events has shrunk to ``rebuild_fraction`` of
its limit and is dropped, to be rebuilt exactly from ``security_events``. Per network and
per process, record limits drop idle states first, then freeze the largest states of
the network over its limit (they overflow from then on); never a state's held events.

Outages are retried until they recover; a stop request interrupts the wait
(``BatchAbortedError``). Other failures to store a vector are retried a bounded number of
times, one vector at a time, before its event is dead-lettered.
"""

import asyncio
import dataclasses
import logging
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Final, Literal, Protocol
from uuid import UUID

from apps.feature_generator.errors import (
    NetworkIdentityMissingError,
    VectorPersistenceError,
    is_transient_error,
)
from apps.feature_generator.metrics import FeatureGeneratorMetrics
from apps.feature_generator.publisher import FeatureVectorPublisher, WindowVectorPublisher
from apps.feature_generator.store import FeatureStore
from apps.feature_generator.windows import EntityWindowTicker, ProfileSource
from packages.database.ids import uuid7
from packages.database.repositories import NetworkScope, StateGap
from packages.events.canonical import (
    AnyCanonicalEvent,
    CanonicalEvent,
    CanonicalEventError,
    NetworkFlowEvent,
    from_envelope,
)
from packages.features import (
    FEATURE_SET_VERSION,
    MAX_AGGREGATION_WINDOW,
    Admission,
    EventFeatureVector,
    EventRecord,
    HostFeatureState,
    ObservationPoint,
    feature_catalog,
)
from packages.features.entity import EntityScope, entities, entity_address, orient, view
from packages.features.ingest import WINDOW_SECONDS, IngestCounters
from packages.features.window_record import EntityWindowVector
from packages.features.windows import flow_records
from packages.kafka import (
    BatchAbortedError,
    CommitPositions,
    ConsumerRecordLike,
    DeserializationError,
    MessageContext,
    RetryPolicy,
    deserialize_envelope,
    trace_id_from_headers,
)
from packages.kafka.dead_letter import FailedRecord
from packages.kafka.retry import Jitter, default_jitter
from packages.observability import log_context
from packages.workspaces.networks import NetworkLookup, ScopeLookup

logger = logging.getLogger(__name__)

# Caps the exponent of the backoff so outages of any length never overflow it.
_MAX_BACKOFF_EXPONENT: Final = 32
_REJECTABLE: Final = (DeserializationError, CanonicalEventError)
Scope = tuple[UUID | None, str]
"""``(network_id, host_id)``: whose rolling state an event joins (network None: the lab). In
an entity-scoped network ``host_id`` is the entity (``ip:<address>``)."""

type PartitionKey = tuple[str, int]


class DeadLetterSink(Protocol):
    """Dead-letters a record (``packages.kafka.DeadLetterPublisher``)."""

    async def publish(
        self,
        record: FailedRecord,
        value: bytes | None,
        error: BaseException,
        *,
        attempts: int,
        consumer_group: str,
    ) -> object:
        """Write the record to the dead-letter topic, or raise."""
        ...


@dataclass(slots=True)
class PipelineStats:
    """Running totals since the pipeline was created.

    Attributes:
        records: Records handled, including duplicates and rejections.
        stored: Vectors stored and published.
        duplicates: Vectors already stored with the same features (recomputations).
        conflicts: Recomputed vectors whose features differ from the stored ones.
        dead_lettered: Records written to the dead-letter topic.
        unattributed: Events without a ``host_id`` (no vector).
        unscoped: Events of no registered network, refused (``DETECTION_UNSCOPED_POLICY``).
        duplicate_events: Events received again while pending or already scored.
        reply_records: Unidirectional reply records of entity-scoped networks (no vector:
            their request counts).
        out_of_scope: Flows of entity-scoped networks with no internal endpoint.
        late_events: Events received no later than an observation already scored: that
            vector missed them.
        warmups: Host states built from the database.
        backfills: Host histories extended from the database.
        partition_resets: Partitions whose state was discarded (another member consumed
            part of them).
        retries: Failed attempts that were retried.
        windows_stored: Entity window vectors stored and published (Step 2.20).
        window_duplicates: Window vectors already stored with the same features.
        window_conflicts: Recomputed window vectors whose features differ (stored kept).
        window_failures: Window vectors that could not be stored (logged, not retried).
    """

    records: int = 0
    stored: int = 0
    duplicates: int = 0
    conflicts: int = 0
    dead_lettered: int = 0
    unattributed: int = 0
    unscoped: int = 0
    dropped_events: int = 0
    duplicate_events: int = 0
    reply_records: int = 0
    out_of_scope: int = 0
    late_events: int = 0
    warmups: int = 0
    backfills: int = 0
    partition_resets: int = 0
    retries: int = 0
    windows_stored: int = 0
    window_duplicates: int = 0
    window_conflicts: int = 0
    window_failures: int = 0


@dataclass(frozen=True, slots=True)
class _Pending:
    context: MessageContext
    value: bytes | None
    event: AnyCanonicalEvent
    host_id: str
    record: EventRecord
    network_id: UUID | None = None

    @property
    def scope(self) -> Scope:
        return self.network_id, self.host_id

    @property
    def partition(self) -> PartitionKey:
        return self.context.topic, self.context.partition


@dataclass(frozen=True, slots=True)
class _Rejected:
    context: MessageContext
    value: bytes | None
    error: Exception
    attempts: int = 1
    trace_id: str | None = None
    event_id: UUID | None = None


@dataclass(slots=True)
class _Host:
    state: HostFeatureState
    partition: PartitionKey
    last_seen: float
    pending: dict[UUID, datetime] = field(default_factory=dict)
    scored: dict[UUID, datetime] = field(default_factory=dict)
    latest: datetime | None = None
    gap: StateGap | None = None
    dropped_counted: int = 0


@dataclass(slots=True)
class _Partition:
    next_offset: int
    last_record_at: float
    newest_receipt: datetime | None = None
    pending: list[_Pending] = field(default_factory=list)
    committed: int | None = None


@dataclass(frozen=True, slots=True)
class _Scored:
    item: _Pending
    vector: EventFeatureVector
    ingest: dict[str, int] | None = None
    """The scope's ingest counters, for an incomplete vector only."""


@dataclass(frozen=True, slots=True)
class _Written:
    stored: frozenset[UUID] = frozenset()
    duplicates: frozenset[UUID] = frozenset()
    conflicts: tuple[_Scored, ...] = ()
    failed: tuple[_Rejected, ...] = ()

    def __add__(self, other: "_Written") -> "_Written":
        return _Written(
            self.stored | other.stored,
            self.duplicates | other.duplicates,
            (*self.conflicts, *other.conflicts),
            (*self.failed, *other.failed),
        )


class FeatureGenerationPipeline:
    """The feature generator's :class:`~packages.kafka.BatchHandler`.

    Args:
        store: Reads host history and opens units of work.
        publisher: Publishes vectors to ``adis.features``.
        dead_letter: Dead-letters rejected records.
        consumer_group: Recorded in dead-letter headers.
        retry_policy: Backoff of every retry, and attempts per vector for failures that
            are not outages.
        stopping: Set on shutdown; interrupts retries.
        allowed_lateness_seconds: Tolerated reordering of the input (see the module).
        history_slack_seconds: History kept per host beyond the longest window.
        idle_host_seconds: A host without events for this long loses its state.
        log_events: Log one line per stored vector with its ids.
        metrics: Prometheus metrics, if exposed.
        clock: Monotonic seconds, for idleness (never for feature values).
        caught_up: Whether the consumer has read every record of a partition (no unread
            backlog). A quiet partition is released only when it is also caught up.
        jitter: Random source of the backoff.
        feature_set_version: The feature set of every vector produced.
        networks: Resolves agents to their networks; without it every event is in the
            lab scope (tests and single-network tools).
        state_max_records: Events one scope's state holds (None: unlimited).
        network_max_records: Events one network's states hold (None: unlimited).
        global_max_records: Events all states hold (None: unlimited).
        max_scopes: States kept at most (None: unlimited).
        rebuild_fraction: Share of its limit an overflowed state shrinks to before it is
            rebuilt from history.
        unscoped_policy: ``lab`` detects events of no network in the lab scope; ``reject``
            dead-letters them (``DETECTION_UNSCOPED_POLICY``).
        scopes: Each network's detection scope (per host, or per entity); without it
            every network is per host.
        entity_cadence: For entity-scoped networks: ``event`` (per-event vectors only),
            ``tick`` (feature set 5.0 window vectors only) or ``both``.
        entity_tick_seconds: Spacing of the ticks.
        entity_max_records: Records one entity's window state holds.
        window_max_records: Records every window state holds together (Step 2.22).
        window_max_entities: Entity window states held at most.
        window_publisher: Publishes window vectors (required unless the cadence is
            ``event``).
        profiles: Reads profile snapshots for the novelty features (None: never ready).
        profile_retry_seconds: How long a missing snapshot is remembered.
    """

    def __init__(
        self,
        *,
        store: FeatureStore,
        publisher: FeatureVectorPublisher,
        dead_letter: DeadLetterSink,
        consumer_group: str,
        retry_policy: RetryPolicy,
        stopping: asyncio.Event,
        allowed_lateness_seconds: float,
        history_slack_seconds: float,
        idle_host_seconds: float,
        log_events: bool = False,
        metrics: FeatureGeneratorMetrics | None = None,
        clock: Callable[[], float] = time.monotonic,
        jitter: Jitter = default_jitter,
        caught_up: Callable[[PartitionKey], bool] = lambda partition: True,
        feature_set_version: str = FEATURE_SET_VERSION,
        networks: NetworkLookup | None = None,
        unscoped_policy: Literal["lab", "reject"] = "lab",
        state_max_records: int | None = None,
        network_max_records: int | None = None,
        global_max_records: int | None = None,
        max_scopes: int | None = None,
        rebuild_fraction: float = 0.5,
        scopes: ScopeLookup | None = None,
        entity_cadence: Literal["event", "tick", "both"] = "event",
        entity_tick_seconds: float = 60.0,
        entity_max_records: int | None = None,
        window_max_records: int | None = None,
        window_max_entities: int | None = None,
        window_publisher: WindowVectorPublisher | None = None,
        profiles: ProfileSource | None = None,
        profile_retry_seconds: float = 60.0,
    ) -> None:
        feature_catalog(feature_set_version)  # an unknown version fails at start-up
        if entity_cadence != "event" and window_publisher is None:
            raise ValueError("the tick cadence needs a window publisher")
        self._feature_set_version = feature_set_version
        self._store = store
        self._publisher = publisher
        self._dead_letter_sink = dead_letter
        self._consumer_group = consumer_group
        self._retry_policy = retry_policy
        self._stopping = stopping
        self._lateness_seconds = allowed_lateness_seconds
        self._lateness = timedelta(seconds=allowed_lateness_seconds)
        self._slack = timedelta(seconds=history_slack_seconds)
        self._idle_host_seconds = idle_host_seconds
        self._log_events = log_events
        self._metrics = metrics
        self._clock = clock
        self._jitter = jitter
        self._caught_up = caught_up
        self._networks = networks
        self._scopes = scopes
        self._entity_scopes: dict[UUID, EntityScope] = {}
        self._observed: dict[Scope, dict[UUID, EventRecord]] = {}
        self._unscoped_policy = unscoped_policy
        self._state_max_records = state_max_records
        self._network_max_records = network_max_records
        self._global_max_records = global_max_records
        self._max_scopes = max_scopes
        self._rebuild_fraction = rebuild_fraction
        retention = WINDOW_SECONDS + int(allowed_lateness_seconds) + int(history_slack_seconds) + 1
        self._ingest_retention = retention
        self._ingest: dict[Scope, IngestCounters] = {}
        self._gap_changes: list[StateGap] = []
        self._cadence = entity_cadence
        self._window_publisher = window_publisher
        self._windows = (
            None
            if entity_cadence == "event"
            else EntityWindowTicker(
                tick_seconds=entity_tick_seconds,
                lateness_seconds=allowed_lateness_seconds,
                history_slack_seconds=history_slack_seconds,
                idle_seconds=idle_host_seconds,
                history=self._window_history,
                profiles=profiles,
                profile_retry_seconds=profile_retry_seconds,
                limit=entity_max_records,
                max_records=window_max_records,
                max_entities=window_max_entities,
                clock=clock,
            )
        )
        self._hosts: dict[Scope, _Host] = {}
        self._partitions: dict[PartitionKey, _Partition] = {}
        self._pending_ids: set[UUID] = set()
        self.stats = PipelineStats()

    @property
    def pending(self) -> int:
        """Events waiting for the watermark."""
        return len(self._pending_ids)

    @property
    def hosts(self) -> int:
        """Hosts with rolling state in memory (a host in two networks counts twice)."""
        return len(self._hosts)

    @property
    def windows(self) -> EntityWindowTicker | None:
        """The tick path, when the entity cadence uses it."""
        return self._windows

    async def __call__(self, records: Sequence[ConsumerRecordLike]) -> CommitPositions:
        """Accept ``records``, score and store every event that became due.

        Returns the offsets that are safe to commit: up to each partition's first event
        still pending.

        Raises:
            BatchAbortedError: If stopping was requested while waiting for an outage.
        """
        started = time.perf_counter()
        now = self._clock()
        rejected: list[_Rejected] = []
        decoded = [self._decode(record) for record in records]
        networks = await self._resolve(
            item for item in decoded if not isinstance(item, BaseException)
        )
        await self._resolve_scopes({network for network in networks.values() if network})
        for record, item in zip(records, decoded, strict=True):
            self._accept(record, item, networks, now, rejected)
        self._enforce_memory()
        due = self._release(now)
        written = await self._score_and_store(due)
        await self._close_windows(now)
        rejected.extend(written.failed)
        await self._dead_letter(rejected)
        self._forget(now)
        await self._record_gaps()
        if records or due:
            self._report(len(records), len(due), written, len(rejected), started)
        return self._positions()

    # ---------------------------------------------------------------------- accept

    @staticmethod
    def _decode(record: ConsumerRecordLike) -> AnyCanonicalEvent | Exception:
        """The record's event, or why it is not one (dead-lettered when accepted)."""
        try:
            return from_envelope(deserialize_envelope(record.value))
        except _REJECTABLE as error:
            return error

    async def _resolve(self, events: Iterable[AnyCanonicalEvent]) -> dict[str, UUID | None]:
        """The network of every agent named by ``events`` (absent: no or unparsable agent)."""
        agents: dict[str, UUID] = {}
        for event in events:
            if event.agent_id is not None and event.agent_id not in agents:
                try:
                    agents[event.agent_id] = UUID(event.agent_id)
                except ValueError:
                    continue  # not an ADIS agent identity: bound to no network
        lookup = self._networks
        if lookup is None or not agents:
            return {}
        resolved = await self._attempt(lambda: lookup.networks(agents.values()), bounded=False)
        return {name: resolved.get(agent) for name, agent in agents.items()}

    async def _resolve_scopes(self, network_ids: set[UUID]) -> None:
        """Remember the entity scope of every entity-scoped network among ``network_ids``."""
        lookup = self._scopes
        if lookup is None or not network_ids:
            return
        resolved = await self._attempt(lambda: lookup.scopes(network_ids), bounded=False)
        for network, scope in resolved.items():
            if scope is None:
                self._entity_scopes.pop(network, None)
            else:
                self._entity_scopes[network] = scope

    def _accept(
        self,
        record: ConsumerRecordLike,
        decoded: AnyCanonicalEvent | Exception,
        networks: dict[str, UUID | None],
        now: float,
        rejected: list[_Rejected],
    ) -> None:
        partition = self._track(record, now)
        context = MessageContext.from_record(record)
        trace_id = trace_id_from_headers(context.headers)
        if isinstance(decoded, Exception):
            rejected.append(_Rejected(context, record.value, decoded, trace_id=trace_id))
            self._count_event("invalid")
            return
        event = decoded
        if event.host_id is None:
            self.stats.unattributed += 1
            self._count_event("unattributed")
            return
        network_id = None if event.agent_id is None else networks.get(event.agent_id)
        if network_id is None and self._unscoped_policy == "reject":
            error = NetworkIdentityMissingError(
                "the event's agent belongs to no registered network"
            )
            rejected.append(
                _Rejected(context, record.value, error, 1, event.trace_id, event.event_id)
            )
            self.stats.unscoped += 1
            self._count_event("unscoped")
            return
        if partition.newest_receipt is None or event.received_at > partition.newest_receipt:
            partition.newest_receipt = event.received_at
        secondary: AnyCanonicalEvent | None = None
        entity_scope = None if network_id is None else self._entity_scopes.get(network_id)
        if entity_scope is not None and self._windows is not None:
            for entity, flow in flow_records(event, entity_scope):
                self._windows.observe(
                    network_id,
                    entity_scope,
                    entity,
                    flow,
                    partition_key(record),
                    record.offset,
                    now,
                )
            if self._cadence == "tick" and isinstance(event, NetworkFlowEvent):
                self._count_event("window")
                return
        if entity_scope is not None and isinstance(event, NetworkFlowEvent):
            oriented = orient(event)
            if oriented.reply:
                self.stats.reply_records += 1
                self._count_event("reply")
                return
            names = entities(oriented.event, entity_scope)
            if not names:
                self.stats.out_of_scope += 1
                self._count_event("out_of_scope")
                return
            event = view(oriented.event, names[0])
            if len(names) > 1:
                secondary = view(oriented.event, names[1])
        host_id = event.host_id
        if host_id is None:  # unreachable: checked above, and a view sets an entity
            return
        item = _Pending(context, record.value, event, host_id, EventRecord.of(event), network_id)
        host = self._hosts.get(item.scope)
        if host is not None:
            known = event.event_id in host.scored or event.event_id in host.pending
        else:
            known = event.event_id in self._pending_ids
        if known:
            self.stats.duplicate_events += 1
            self._count_event("duplicate")
            return
        counters = self._ingest.get(item.scope)
        if counters is None:
            counters = self._ingest[item.scope] = IngestCounters(
                retention_seconds=self._ingest_retention
            )
        counters.add(event)  # before the state may drop its details
        if host is not None:
            host.last_seen = now
            host.partition = item.partition
            admission = host.state.add(item.record)
            if admission is Admission.LATE and item.record.event_time > host.state.complete_since:
                self._note_late(item, host)
            elif admission is Admission.DROPPED:
                self._note_overflow(item.scope, host)
        partition.pending.append(item)
        self._pending_ids.add(event.event_id)
        if host is not None:
            host.pending[event.event_id] = item.record.event_time
        if secondary is not None:
            self._observe(network_id, secondary, item.partition, now)

    def _observe(
        self,
        network_id: UUID | None,
        event: AnyCanonicalEvent,
        partition: PartitionKey,
        now: float,
    ) -> None:
        """An internal responder's state sees a flow it gets no vector for (entity scope)."""
        if event.host_id is None:
            return
        scope: Scope = (network_id, event.host_id)
        record = EventRecord.of(event)
        counters = self._ingest.get(scope)
        if counters is None:
            counters = self._ingest[scope] = IngestCounters(
                retention_seconds=self._ingest_retention
            )
        counters.add(event)
        host = self._hosts.get(scope)
        if host is None:
            # Held until the state is built: the stored row may not be visible yet.
            self._observed.setdefault(scope, {})[record.event_id] = record
            return
        host.last_seen = now
        host.partition = partition
        if host.state.add(record) is Admission.DROPPED:
            self._note_overflow(scope, host)

    def _track(self, record: ConsumerRecordLike, now: float) -> _Partition:
        """The partition's state; discarded when another member consumed part of it.

        Offsets of ``adis.security.events`` are consecutive (idempotent producer, no
        transactions, no compaction). A record past the next expected offset means
        another group member processed the records in between, so the hosts of the
        partition may have missed events: their state is dropped and rebuilt from the
        database. An offset behind it is a redelivery, which deduplication absorbs.
        """
        key = (record.topic, record.partition)
        partition = self._partitions.get(key)
        if partition is not None and record.offset > partition.next_offset:
            self._reset(key)
            partition = None
        if partition is None:
            partition = _Partition(next_offset=record.offset, last_record_at=now)
            self._partitions[key] = partition
        partition.next_offset = max(partition.next_offset, record.offset + 1)
        partition.last_record_at = now
        return partition

    def _reset(self, key: PartitionKey) -> None:
        if self._windows is not None:
            self._windows.reset(key)
        partition = self._partitions.pop(key)
        for item in partition.pending:
            self._pending_ids.discard(item.event.event_id)
        dropped = [scope for scope, host in self._hosts.items() if host.partition == key]
        for scope in dropped:
            del self._hosts[scope]
        self.stats.partition_resets += 1
        if self._metrics is not None:
            self._metrics.partition_resets.inc()
        logger.warning(
            "partition state discarded: another consumer processed part of it",
            extra={
                "action": "feature_generator_partition_reset",
                "topic": key[0],
                "partition": key[1],
                "pending_dropped": len(partition.pending),
                "hosts_dropped": len(dropped),
            },
        )

    def _note_late(self, item: _Pending, host: _Host) -> None:
        self.stats.late_events += 1
        self._count_event("late")
        known_until = host.state.known_until
        lateness = None if known_until is None else known_until - item.record.received_at
        with log_context(
            trace_id=item.event.trace_id, event_id=item.event.event_id, host_id=item.host_id
        ):
            logger.warning(
                "late event: vectors already scored for this host did not include it",
                extra={
                    "action": "feature_generator_late_event",
                    "late_by_seconds": None if lateness is None else lateness.total_seconds(),
                },
            )

    # --------------------------------------------------------------------- release

    def _release(self, now: float) -> list[_Pending]:
        """Take the pending events that are due (see the module docstring)."""
        due: list[_Pending] = []
        for key, partition in self._partitions.items():
            if not partition.pending:
                continue
            newest = partition.newest_receipt  # set by every pending event
            quiet = self._quiet(key, partition, now)
            if newest is None or quiet:
                ready, waiting = partition.pending, []
            else:
                horizon = newest - self._lateness
                ready = [item for item in partition.pending if item.record.received_at <= horizon]
                waiting = [item for item in partition.pending if item.record.received_at > horizon]
            partition.pending = waiting
            due.extend(ready)
        for item in due:
            self._pending_ids.discard(item.event.event_id)
        return due

    def _quiet(self, key: PartitionKey, partition: _Partition, now: float) -> bool:
        # "No record arrived lately" is not "no unread record": a partition crowded out
        # of polls by a backlog elsewhere is quiet only once the consumer caught up.
        return now - partition.last_record_at >= self._lateness_seconds and self._caught_up(key)

    # ----------------------------------------------------------------------- ticks

    async def _window_history(
        self, network_id: UUID | None, entity: str, since: datetime, received_until: datetime
    ) -> list[CanonicalEvent]:
        events = await self._attempt(
            lambda: self._store.load_history(
                entity,
                scope=NetworkScope(network_id),
                since=since,
                received_until=received_until,
            ),
            bounded=False,
        )
        return list(events)

    async def _close_windows(self, now: float) -> None:
        """Close the due ticks, then store and publish their vectors (one transaction)."""
        ticker = self._windows
        if ticker is None:
            return
        watermarks = {
            key: (partition.newest_receipt, self._quiet(key, partition, now))
            for key, partition in self._partitions.items()
        }
        vectors = await ticker.close(watermarks)
        if not vectors:
            return
        try:
            stored, duplicates, conflicts = await self._attempt(
                lambda: self._write_windows(vectors), bounded=False
            )
        except BatchAbortedError:
            raise
        except Exception as error:
            self.stats.window_failures += len(vectors)
            logger.exception(
                "window vectors could not be stored; their ticks are not retried",
                extra={
                    "action": "feature_generator_windows_failed",
                    "vectors": len(vectors),
                    "error_type": type(error).__name__,
                },
            )
            return
        self.stats.windows_stored += stored
        self.stats.window_duplicates += duplicates
        self.stats.window_conflicts += len(conflicts)
        for vector in conflicts:
            with log_context(host_id=vector.host_id):
                logger.warning(
                    "recomputed window vector differs from the stored one; stored kept",
                    extra={
                        "action": "feature_generator_window_conflict",
                        "vector_id": str(vector.id),
                    },
                )
        if self._metrics is not None:
            self._metrics.vectors.labels("window_stored").inc(stored)
            self._metrics.vectors.labels("window_duplicate").inc(duplicates)
            self._metrics.vectors.labels("window_conflict").inc(len(conflicts))

    async def _write_windows(
        self, vectors: Sequence[EntityWindowVector]
    ) -> tuple[int, int, list[EntityWindowVector]]:
        publisher = self._window_publisher
        if publisher is None:  # unreachable: required with a tick cadence
            raise RuntimeError("no window publisher")
        async with self._store.unit_of_work() as writer:
            result = await writer.store_windows(vectors)
            inserted = set(result.inserted)
            stored = await writer.find_features(
                vector.id for vector in vectors if vector.id not in inserted
            )
            conflicts = [
                vector
                for vector in vectors
                if vector.id in stored and stored[vector.id] != vector.features
            ]
            await publisher.publish([vector for vector in vectors if vector.id in inserted])
        return len(inserted), len(vectors) - len(inserted) - len(conflicts), conflicts

    # ----------------------------------------------------------------------- score

    async def _score_and_store(self, due: Sequence[_Pending]) -> _Written:
        if not due:
            return _Written()
        by_scope: dict[Scope, list[_Pending]] = {}
        for item in due:
            by_scope.setdefault(item.scope, []).append(item)
        scored: list[_Scored] = []
        for scope, items in by_scope.items():
            # Receipt order keeps the state on its incremental path; any order is exact.
            items.sort(key=lambda item: (item.record.received_at, item.record.event_id))
            host = await self._prepare(scope, items)
            self._note_overflow(scope, host)
            counters = self._ingest[scope]
            for item in items:
                at = ObservationPoint.for_event(item.event)
                vector = host.state.vector(at)
                ingest = (
                    None
                    if host.state.complete(at)
                    else counters.read(item.event.received_at).as_dict()
                )
                if ingest is not None and self._metrics is not None:
                    self._metrics.incomplete_vectors.inc()
                scored.append(
                    _Scored(
                        item, EventFeatureVector.from_vector(item.event.event_id, vector), ingest
                    )
                )
                host.pending.pop(item.event.event_id, None)
                host.scored[item.event.event_id] = item.record.event_time
                if host.latest is None or vector.as_of > host.latest:
                    host.latest = vector.as_of
        written = await self._store_and_publish(scored)
        if self._log_events:
            self._log_stored(scored, written.stored)
        return written

    async def _prepare(self, scope: Scope, items: Sequence[_Pending]) -> _Host:
        """The host's state in its network, with history back to every item's window start.

        History is loaded up to the newest receipt seen on the host's partition: events
        received later arrive through Kafka, and every event consumed so far (even one
        whose state was compacted) is reloaded.
        """
        earliest = min(item.record.event_time for item in items)
        since = earliest - MAX_AGGREGATION_WINDOW - self._slack
        received_until = max(
            receipt
            for item in items
            if (receipt := self._partitions[item.partition].newest_receipt) is not None
        )
        host = self._hosts.get(scope)
        host_id = scope[1]
        if host is None:
            state = HostFeatureState(
                host_id,
                complete_since=since,
                feature_set_version=self._feature_set_version,
                limit=self._state_max_records,
            )
            state.backfill(await self._history(scope, since, received_until), since=since)
            host = _Host(state, partition=items[0].partition, last_seen=self._clock())
            for item in items:
                state.add(item.record)
            for observed in self._observed.pop(scope, {}).values():
                state.add(observed)
            for partition in self._partitions.values():
                for waiting in partition.pending:
                    if waiting.scope == scope:
                        state.add(waiting.record)
                        host.pending[waiting.event.event_id] = waiting.record.event_time
            self._hosts[scope] = host
            self._count_history("warmup")
        elif earliest - MAX_AGGREGATION_WINDOW < host.state.complete_since:
            host.state.backfill(await self._history(scope, since, received_until), since=since)
            self._count_history("backfill")
        return host

    async def _history(
        self, scope: Scope, since: datetime, received_until: datetime
    ) -> list[EventRecord]:
        network_id, host_id = scope
        events = await self._attempt(
            lambda: self._store.load_history(
                host_id,
                scope=NetworkScope(network_id),
                since=since,
                received_until=received_until,
            ),
            bounded=False,
        )
        entity_scope = None if network_id is None else self._entity_scopes.get(network_id)
        if entity_scope is not None and entity_address(host_id) is not None:
            return list(_entity_records(events, host_id, entity_scope))
        return [EventRecord.of(event) for event in events if event.host_id == host_id]

    # ---------------------------------------------------------------- store/publish

    async def _store_and_publish(self, scored: Sequence[_Scored]) -> _Written:
        try:
            return await self._attempt(lambda: self._write(scored), bounded=False)
        except BatchAbortedError:
            raise
        except Exception as error:
            logger.warning(
                "vectors could not be stored; retrying them one by one",
                extra={
                    "action": "feature_generator_batch_isolated",
                    "vectors": len(scored),
                    "error_type": type(error).__name__,
                },
            )
        written = _Written()
        for item in scored:

            async def write_one(item: _Scored = item) -> _Written:
                return await self._write([item])

            try:
                written += await self._attempt(write_one, bounded=True)
            except BatchAbortedError:
                raise
            except Exception as error:
                event = item.item.event
                failure = _Rejected(
                    item.item.context,
                    item.item.value,
                    VectorPersistenceError.from_error(error),
                    self._retry_policy.max_attempts,
                    event.trace_id,
                    event.event_id,
                )
                written += _Written(failed=(failure,))
        return written

    async def _write(self, scored: Sequence[_Scored]) -> _Written:
        async with self._store.unit_of_work() as writer:
            result = await writer.store_vectors(
                [item.vector for item in scored],
                {item.vector.id: item.item.network_id for item in scored},
                {item.vector.id: item.ingest for item in scored if item.ingest is not None},
            )
            inserted = set(result.inserted)
            stored = await writer.find_features(
                item.vector.id for item in scored if item.vector.id not in inserted
            )
            conflicts = tuple(
                item
                for item in scored
                if item.vector.id in stored and stored[item.vector.id] != item.vector.features
            )
            await self._publisher.publish(
                [
                    (item.vector, item.item.event.trace_id)
                    for item in scored
                    if item.vector.id in inserted
                ]
            )
        conflicting = {item.vector.id for item in conflicts}
        return _Written(
            stored=frozenset(inserted),
            duplicates=frozenset(
                item.vector.id for item in scored if item.vector.id not in inserted
            )
            - conflicting,
            conflicts=conflicts,
        )

    # ----------------------------------------------------------------- dead letters

    async def _dead_letter(self, rejected: Sequence[_Rejected]) -> None:
        for item in rejected:

            async def publish(item: _Rejected = item) -> object:
                return await self._dead_letter_sink.publish(
                    item.context,
                    item.value,
                    item.error,
                    attempts=item.attempts,
                    consumer_group=self._consumer_group,
                )

            await self._attempt(publish, bounded=False)
            with log_context(trace_id=item.trace_id, event_id=item.event_id):
                logger.warning(
                    "record dead-lettered",
                    extra={
                        "action": "feature_generator_record_dead_lettered",
                        "topic": item.context.topic,
                        "partition": item.context.partition,
                        "offset": item.context.offset,
                        "error_type": type(item.error).__name__,
                        "reason": str(item.error),
                    },
                )

    # ---------------------------------------------------------------- bookkeeping

    def _forget(self, now: float) -> None:
        """Drop idle hosts, and history no pending or future event needs."""
        if self._windows is not None:
            self._windows.forget(now)
        receipts = [p.newest_receipt for p in self._partitions.values() if p.newest_receipt]
        if self._observed and receipts:
            horizon = max(receipts) - MAX_AGGREGATION_WINDOW - self._slack - self._lateness
            for scope, held in list(self._observed.items()):
                kept = {key: rec for key, rec in held.items() if rec.received_at >= horizon}
                if kept:
                    self._observed[scope] = kept
                else:
                    del self._observed[scope]
        for scope, host in list(self._hosts.items()):
            if not host.pending and now - host.last_seen >= self._idle_host_seconds:
                self._drop_state(scope, host, "rebuilt")
                self._ingest.pop(scope, None)
                continue
            if host.latest is None:
                continue
            keep_from = min([host.latest, *host.pending.values()])
            if host.state.compact(keep_from - MAX_AGGREGATION_WINDOW - self._slack):
                cutoff = host.state.complete_since
                host.scored = {
                    event_id: moment for event_id, moment in host.scored.items() if moment > cutoff
                }
            if host.gap is not None and host.state.dropped is None:
                self._close_gap(host, "compacted")
            limit = host.state.limit
            if (
                host.state.dropped is not None
                and not host.pending
                and limit is not None
                and len(host.state) <= limit * self._rebuild_fraction
            ):
                self._drop_state(scope, host, "rebuilt")  # rebuilt exactly from history
        if self._metrics is not None:
            self._metrics.overflowing_scopes.set(
                sum(host.gap is not None for host in self._hosts.values())
            )
            self._metrics.held_records.set(sum(len(host.state) for host in self._hosts.values()))
            if self._windows is not None:
                self._metrics.window_entities.set(self._windows.entities)
                self._metrics.window_held_records.set(self._windows.held_records)

    # ------------------------------------------------------------------- overflow

    def _note_overflow(self, scope: Scope, host: _Host) -> None:
        """Bring the host's gap and drop counters up to date with its state."""
        span = host.state.dropped
        if span is None:
            return
        fresh = span.count - host.dropped_counted
        if fresh <= 0:
            return
        host.dropped_counted = span.count
        self.stats.dropped_events += fresh
        if self._metrics is not None:
            self._metrics.dropped_events.inc(fresh)
        if host.gap is None:
            network_id, host_id = scope
            host.gap = StateGap(uuid7(), network_id, host_id, span.first_received_at, span.count)
            logger.warning(
                "rolling state overflowed: detection capability reduced for this host",
                extra={
                    "action": "feature_generator_state_overflow",
                    "host_id": host_id,
                    "network_id": None if network_id is None else str(network_id),
                    "limit": host.state.limit,
                },
            )
        else:
            host.gap = dataclasses.replace(host.gap, dropped_events=span.count)
        self._gap_changes.append(host.gap)

    def _close_gap(self, host: _Host, recovery: str) -> None:
        gap = host.gap
        if gap is None:
            return
        ended = max(host.state.known_until or gap.started_at, gap.started_at)
        self._gap_changes.append(
            dataclasses.replace(
                gap,
                dropped_events=max(gap.dropped_events, host.dropped_counted),
                ended_at=ended,
                recovery=recovery,
            )
        )
        host.gap = None
        host.dropped_counted = 0

    def _drop_state(self, scope: Scope, host: _Host, recovery: str) -> None:
        self._close_gap(host, recovery)
        del self._hosts[scope]

    async def _record_gaps(self) -> None:
        if not self._gap_changes:
            return
        changes, self._gap_changes = self._gap_changes, []
        await self._attempt(lambda: self._store.record_gaps(changes), bounded=False)

    def _enforce_memory(self) -> None:
        """Keep states within the scope and record limits (idle states first)."""
        if self._max_scopes is not None and len(self._hosts) > self._max_scopes:
            self._shed(list(self._hosts), len(self._hosts) - self._max_scopes, "scopes")
        if self._network_max_records is not None:
            by_network: dict[UUID | None, list[Scope]] = {}
            for scope in self._hosts:
                by_network.setdefault(scope[0], []).append(scope)
            for scopes in by_network.values():
                self._limit_records(scopes, self._network_max_records)
        if self._global_max_records is not None:
            self._limit_records(list(self._hosts), self._global_max_records)

    def _limit_records(self, scopes: list[Scope], limit: int) -> None:
        held = sum(len(self._hosts[scope].state) for scope in scopes if scope in self._hosts)
        if held <= limit:
            return
        held -= self._shed(scopes, held - limit, "records")
        if held <= limit:
            return
        # Still over: freeze the largest states (they overflow from now on).
        live = sorted(
            (scope for scope in scopes if scope in self._hosts),
            key=lambda scope: (-len(self._hosts[scope].state), str(scope[0]), scope[1]),
        )
        for scope in live:
            state = self._hosts[scope].state
            state.limit = min(state.limit or len(state), max(1, len(state)))
            held -= len(state)
            if self._metrics is not None:
                self._metrics.memory_pressure.labels("frozen").inc()
            if held <= limit:
                break

    def _shed(self, scopes: list[Scope], excess: int, kind: str) -> int:
        """Drop idle states (no pending event), least recently seen first.

        Returns how many held events (or, for ``kind="scopes"``, states) were freed.
        """
        idle = sorted(
            (scope for scope in scopes if scope in self._hosts and not self._hosts[scope].pending),
            key=lambda scope: self._hosts[scope].last_seen,
        )
        freed = 0
        for scope in idle:
            if freed >= excess:
                break
            host = self._hosts[scope]
            freed += 1 if kind == "scopes" else len(host.state)
            self._drop_state(scope, host, "rebuilt")
            if self._metrics is not None:
                self._metrics.memory_pressure.labels("idle_dropped").inc()
        return freed

    def _positions(self) -> dict[PartitionKey, int]:
        """Next offsets to commit that changed: each partition's first pending event."""
        positions: dict[PartitionKey, int] = {}
        for key, partition in self._partitions.items():
            position = min(
                (item.context.offset for item in partition.pending),
                default=partition.next_offset,
            )
            held = None if self._windows is None else self._windows.hold(key)
            if held is not None:
                position = min(position, held)
            if position != partition.committed:
                positions[key] = position
                partition.committed = position
        return positions

    def _count_event(self, outcome: str) -> None:
        if self._metrics is not None:
            self._metrics.events.labels(outcome).inc()

    def _count_history(self, kind: str) -> None:
        if kind == "warmup":
            self.stats.warmups += 1
        else:
            self.stats.backfills += 1
        if self._metrics is not None:
            self._metrics.history_loads.labels(kind).inc()

    def _report(
        self, records: int, due: int, written: _Written, dead_lettered: int, started: float
    ) -> None:
        stats = self.stats
        stats.records += records
        stats.stored += len(written.stored)
        stats.duplicates += len(written.duplicates)
        stats.conflicts += len(written.conflicts)
        stats.dead_lettered += dead_lettered
        for item in written.conflicts:
            event = item.item.event
            with log_context(
                trace_id=event.trace_id, event_id=event.event_id, host_id=event.host_id
            ):
                logger.warning(
                    "recomputed feature vector differs from the stored one; stored kept",
                    extra={"action": "feature_generator_vector_conflict"},
                )
        metrics = self._metrics
        if metrics is not None:
            metrics.records.inc(records)
            metrics.vectors.labels("stored").inc(len(written.stored))
            metrics.vectors.labels("duplicate").inc(len(written.duplicates))
            metrics.vectors.labels("conflict").inc(len(written.conflicts))
            metrics.vectors.labels("dead_lettered").inc(len(written.failed))
            metrics.pending_events.set(self.pending)
            metrics.hosts.set(self.hosts)
            metrics.batch_duration.observe(time.perf_counter() - started)
        logger.info(
            "feature batch processed",
            extra={
                "action": "feature_generator_batch_processed",
                "records": records,
                "scored": due,
                "stored": len(written.stored),
                "duplicates": len(written.duplicates),
                "conflicts": len(written.conflicts),
                "dead_lettered": dead_lettered,
                "pending": self.pending,
                "hosts": self.hosts,
                "latency_ms": round((time.perf_counter() - started) * 1000, 1),
            },
        )

    def _log_stored(self, scored: Iterable[_Scored], stored: frozenset[UUID]) -> None:
        for item in scored:
            if item.vector.id not in stored:
                continue
            event = item.item.event
            with log_context(
                trace_id=event.trace_id, event_id=event.event_id, host_id=event.host_id
            ):
                logger.info(
                    "feature vector stored and published",
                    extra={
                        "action": "feature_generator_vector_stored",
                        "vector_id": str(item.vector.id),
                    },
                )

    # -------------------------------------------------------------------- retrying

    async def _attempt[T](self, operation: Callable[[], Awaitable[T]], *, bounded: bool) -> T:
        """Run ``operation`` until it succeeds.

        Outages are retried until they recover. Other failures are raised at once, or,
        when ``bounded``, after ``max_attempts`` attempts.
        """
        failures = 0
        attempts = 0
        while True:
            try:
                return await operation()
            except Exception as error:
                transient = is_transient_error(error)
                if not transient:
                    attempts += 1
                    if not bounded or attempts >= self._retry_policy.max_attempts:
                        raise
                failures += 1
                delay = self._retry_policy.backoff_seconds(
                    min(failures, _MAX_BACKOFF_EXPONENT), self._jitter
                )
                self.stats.retries += 1
                if self._metrics is not None:
                    self._metrics.retries.labels("outage" if transient else "other").inc()
                logger.warning(
                    "feature generator operation failed; retrying",
                    extra={
                        "action": "feature_generator_retry",
                        "error_type": type(error).__name__,
                        "transient": transient,
                        "attempt": failures,
                        "retry_in_ms": round(delay * 1000),
                    },
                )
                await self._pause(delay)

    async def _pause(self, seconds: float) -> None:
        """Wait before a retry; a stop request ends the wait and aborts the batch."""
        if not self._stopping.is_set():
            try:
                await asyncio.wait_for(self._stopping.wait(), timeout=seconds)
            except TimeoutError:
                return
        raise BatchAbortedError("stopping before the batch was settled")


def partition_key(record: ConsumerRecordLike) -> PartitionKey:
    """``(topic, partition)`` of a consumed record."""
    return record.topic, record.partition


def _entity_records(
    events: Iterable[AnyCanonicalEvent], entity: str, scope: EntityScope
) -> Iterable[EventRecord]:
    """An entity's history from the events naming its address (Step 2.19).

    The same orientation and projection as :meth:`FeatureGenerationPipeline._accept`:
    replies, and flows the entity is not an internal endpoint of, are left out.
    """
    for event in events:
        if not isinstance(event, NetworkFlowEvent):
            continue
        oriented = orient(event)
        if oriented.reply or entity not in entities(oriented.event, scope):
            continue
        yield EventRecord.of(view(oriented.event, entity))
