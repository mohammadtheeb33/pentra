"""Streaming feature generation: one exact, deterministic vector per event.

For each poll (and, when nothing arrives, once per poll timeout):

1. **Accept** each record of ``adis.security.events``. An invalid record is
   dead-lettered. An event without a ``host_id`` gets no vector (host features need a
   host). Other events join their host's rolling state and wait as *pending*.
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
5. **Commit** Kafka offsets only up to each partition's first pending event, so a crash
   or a rebalance redelivers every event not yet scored. Recomputing a vector gives the
   same id and values, so redeliveries are harmless.

Outages are retried until they recover; a stop request interrupts the wait
(``BatchAbortedError``). Other failures to store a vector are retried a bounded number of
times, one vector at a time, before its event is dead-lettered.
"""

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Final, Protocol
from uuid import UUID

from apps.feature_generator.errors import VectorPersistenceError, is_transient_error
from apps.feature_generator.metrics import FeatureGeneratorMetrics
from apps.feature_generator.publisher import FeatureVectorPublisher
from apps.feature_generator.store import FeatureStore
from packages.events.canonical import AnyCanonicalEvent, CanonicalEventError, from_envelope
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

logger = logging.getLogger(__name__)

# Caps the exponent of the backoff so outages of any length never overflow it.
_MAX_BACKOFF_EXPONENT: Final = 32
_REJECTABLE: Final = (DeserializationError, CanonicalEventError)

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
        duplicate_events: Events received again while pending or already scored.
        late_events: Events received no later than an observation already scored: that
            vector missed them.
        warmups: Host states built from the database.
        backfills: Host histories extended from the database.
        partition_resets: Partitions whose state was discarded (another member consumed
            part of them).
        retries: Failed attempts that were retried.
    """

    records: int = 0
    stored: int = 0
    duplicates: int = 0
    conflicts: int = 0
    dead_lettered: int = 0
    unattributed: int = 0
    duplicate_events: int = 0
    late_events: int = 0
    warmups: int = 0
    backfills: int = 0
    partition_resets: int = 0
    retries: int = 0


@dataclass(frozen=True, slots=True)
class _Pending:
    context: MessageContext
    value: bytes | None
    event: AnyCanonicalEvent
    host_id: str
    record: EventRecord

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
    ) -> None:
        feature_catalog(feature_set_version)  # an unknown version fails at start-up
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
        self._hosts: dict[str, _Host] = {}
        self._partitions: dict[PartitionKey, _Partition] = {}
        self._pending_ids: set[UUID] = set()
        self.stats = PipelineStats()

    @property
    def pending(self) -> int:
        """Events waiting for the watermark."""
        return len(self._pending_ids)

    @property
    def hosts(self) -> int:
        """Hosts with rolling state in memory."""
        return len(self._hosts)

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
        for record in records:
            self._accept(record, now, rejected)
        due = self._release(now)
        written = await self._score_and_store(due)
        rejected.extend(written.failed)
        await self._dead_letter(rejected)
        self._forget(now)
        if records or due:
            self._report(len(records), len(due), written, len(rejected), started)
        return self._positions()

    # ---------------------------------------------------------------------- accept

    def _accept(self, record: ConsumerRecordLike, now: float, rejected: list[_Rejected]) -> None:
        partition = self._track(record, now)
        context = MessageContext.from_record(record)
        trace_id = trace_id_from_headers(context.headers)
        try:
            envelope = deserialize_envelope(record.value)
            trace_id = envelope.trace_id
            event = from_envelope(envelope)
        except _REJECTABLE as error:
            rejected.append(_Rejected(context, record.value, error, trace_id=trace_id))
            self._count_event("invalid")
            return
        if event.host_id is None:
            self.stats.unattributed += 1
            self._count_event("unattributed")
            return
        if partition.newest_receipt is None or event.received_at > partition.newest_receipt:
            partition.newest_receipt = event.received_at
        item = _Pending(context, record.value, event, event.host_id, EventRecord.of(event))
        host = self._hosts.get(item.host_id)
        if host is not None:
            host.last_seen = now
            host.partition = item.partition
            admission = host.state.add(item.record)
            if admission is Admission.LATE and item.record.event_time > host.state.complete_since:
                self._note_late(item, host)
            known = event.event_id in host.scored or event.event_id in host.pending
        else:
            known = event.event_id in self._pending_ids
        if known:
            self.stats.duplicate_events += 1
            self._count_event("duplicate")
            return
        partition.pending.append(item)
        self._pending_ids.add(event.event_id)
        if host is not None:
            host.pending[event.event_id] = item.record.event_time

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
        partition = self._partitions.pop(key)
        for item in partition.pending:
            self._pending_ids.discard(item.event.event_id)
        dropped = [host_id for host_id, host in self._hosts.items() if host.partition == key]
        for host_id in dropped:
            del self._hosts[host_id]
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
            # "No record arrived lately" is not "no unread record": a partition crowded out
            # of polls by a backlog elsewhere is quiet only once the consumer caught up.
            quiet = now - partition.last_record_at >= self._lateness_seconds and (
                self._caught_up(key)
            )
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

    # ----------------------------------------------------------------------- score

    async def _score_and_store(self, due: Sequence[_Pending]) -> _Written:
        if not due:
            return _Written()
        by_host: dict[str, list[_Pending]] = {}
        for item in due:
            by_host.setdefault(item.host_id, []).append(item)
        scored: list[_Scored] = []
        for host_id, items in by_host.items():
            # Receipt order keeps the state on its incremental path; any order is exact.
            items.sort(key=lambda item: (item.record.received_at, item.record.event_id))
            host = await self._prepare(host_id, items)
            for item in items:
                vector = host.state.vector(ObservationPoint.for_event(item.event))
                scored.append(
                    _Scored(item, EventFeatureVector.from_vector(item.event.event_id, vector))
                )
                host.pending.pop(item.event.event_id, None)
                host.scored[item.event.event_id] = item.record.event_time
                if host.latest is None or vector.as_of > host.latest:
                    host.latest = vector.as_of
        written = await self._store_and_publish(scored)
        if self._log_events:
            self._log_stored(scored, written.stored)
        return written

    async def _prepare(self, host_id: str, items: Sequence[_Pending]) -> _Host:
        """The host's state, with history reaching back to every item's window start.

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
        host = self._hosts.get(host_id)
        if host is None:
            state = HostFeatureState(
                host_id, complete_since=since, feature_set_version=self._feature_set_version
            )
            state.backfill(await self._history(host_id, since, received_until), since=since)
            host = _Host(state, partition=items[0].partition, last_seen=self._clock())
            for item in items:
                state.add(item.record)
            for partition in self._partitions.values():
                for waiting in partition.pending:
                    if waiting.host_id == host_id:
                        state.add(waiting.record)
                        host.pending[waiting.event.event_id] = waiting.record.event_time
            self._hosts[host_id] = host
            self._count_history("warmup")
        elif earliest - MAX_AGGREGATION_WINDOW < host.state.complete_since:
            host.state.backfill(await self._history(host_id, since, received_until), since=since)
            self._count_history("backfill")
        return host

    async def _history(
        self, host_id: str, since: datetime, received_until: datetime
    ) -> list[EventRecord]:
        events = await self._attempt(
            lambda: self._store.load_history(host_id, since=since, received_until=received_until),
            bounded=False,
        )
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
            result = await writer.store_vectors([item.vector for item in scored])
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
        for host_id, host in list(self._hosts.items()):
            if not host.pending and now - host.last_seen >= self._idle_host_seconds:
                del self._hosts[host_id]
                continue
            if host.latest is None:
                continue
            keep_from = min([host.latest, *host.pending.values()])
            if host.state.compact(keep_from - MAX_AGGREGATION_WINDOW - self._slack):
                cutoff = host.state.complete_since
                host.scored = {
                    event_id: moment for event_id, moment in host.scored.items() if moment > cutoff
                }

    def _positions(self) -> dict[PartitionKey, int]:
        """Next offsets to commit that changed: each partition's first pending event."""
        positions: dict[PartitionKey, int] = {}
        for key, partition in self._partitions.items():
            position = min(
                (item.context.offset for item in partition.pending),
                default=partition.next_offset,
            )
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
