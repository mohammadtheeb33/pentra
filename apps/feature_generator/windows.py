"""Entity window ticks: feature set 5.0 vectors of the feature generator (Step 2.20-a).

In an entity-scoped network whose cadence is ``tick`` (or ``both``), every flow is seen by
each of its internal endpoints (:func:`~packages.features.windows.flow_records`, reply
records included) and held in that entity's
:class:`~packages.features.window_state.EntityWindowState`. Ticks are the multiples of
``tick_seconds`` since the Unix epoch. At tick ``b`` an entity observes ``as_of = b`` and
``known_at = b + allowed_lateness``, and gets a vector when it is active (a known record in
the last five minutes). Everything about a vector is defined by the stored data alone, so
offline evaluation and the backfill compute the same one.

**When a tick closes.** Per partition, like a pending event received at ``known_at``
(the module docstring of :mod:`apps.feature_generator.pipeline`): once the partition has
delivered a record received ``allowed_lateness`` after it, or once the partition is quiet
and caught up. A tick closes once; a record that arrives later counts in later ticks only
(``late_records``).

**State.** An entity's state is built at its first tick from ``security_events`` (six
hours of history and the records already seen), extended when a window reaches further
back, compacted after every tick and dropped after ``idle_seconds`` without records. A
partition whose records another consumer processed loses its entities (they are rebuilt).

**Offsets.** A record is needed until the tick that first reads it closes; afterwards its
row in ``security_events`` serves any rebuild. :meth:`EntityWindowTicker.hold` is the
first such record's offset, so a restart never skips a tick that was not closed.

**Profiles.** The snapshot of a vector's day (:mod:`packages.features.profiles`) is read
once per network and day; a missing one is asked again after ``profile_retry_seconds``.
"""

import logging
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Final, Protocol
from uuid import UUID

from packages.events.canonical import CanonicalEvent
from packages.features.entity import EntityScope
from packages.features.observation import ObservationPoint
from packages.features.profiles import ProfileSnapshot, snapshot_day
from packages.features.rolling import Admission, IncompleteHistoryError
from packages.features.window_record import EntityWindowVector
from packages.features.window_state import EntityWindowState, RecordBudget
from packages.features.windows import (
    ACTIVE_WINDOW,
    BEACON_WINDOW,
    ONE_HOUR,
    FlowRecord,
    flow_record,
    tick_ceil,
)

logger = logging.getLogger(__name__)

SNAPSHOT_CACHE_DAYS: Final = 3

type PartitionKey = tuple[str, int]
type Scope = tuple[UUID | None, str]
type HistoryLoader = Callable[
    [UUID | None, str, datetime, datetime], Awaitable[list[CanonicalEvent]]
]
"""``(network, entity, since, received_until)`` -> the stored events naming the entity."""


class ProfileSource(Protocol):
    """Reads a network's profile snapshot of a day (``packages.database.profiles``)."""

    async def snapshot(self, network_id: UUID, day: date) -> ProfileSnapshot | None:
        """The snapshot of ``day``; None while it is not built."""
        ...


@dataclass(slots=True)
class _Entity:
    network_id: UUID | None
    entity: str
    scope: EntityScope
    partition: PartitionKey
    last_seen: float
    state: EntityWindowState | None = None
    buffer: dict[UUID, FlowRecord] = field(default_factory=dict)
    latest: datetime | None = None


@dataclass(slots=True)
class _Cursor:
    next_tick: datetime | None = None
    holds: deque[tuple[datetime, int]] = field(default_factory=deque)


@dataclass(slots=True)
class TickStats:
    """Running totals of the tick path.

    Attributes:
        windows: Window vectors produced.
        incomplete: Of those, with ``window_state_complete = 0`` (overflow).
        late_records: Records that arrived after a tick reading them had closed.
        dropped_records: Records an entity's full state, or the full process budget,
            could not hold.
        refused_entities: Records of new entities beyond ``max_entities``.
        warmups: Entity states built from history.
        backfills: Entity histories extended.
    """

    windows: int = 0
    incomplete: int = 0
    late_records: int = 0
    dropped_records: int = 0
    refused_entities: int = 0
    warmups: int = 0
    backfills: int = 0


class EntityWindowTicker:
    """The tick path of the feature generator (see the module docstring)."""

    def __init__(
        self,
        *,
        tick_seconds: float,
        lateness_seconds: float,
        history_slack_seconds: float,
        idle_seconds: float,
        history: HistoryLoader,
        profiles: ProfileSource | None = None,
        profile_retry_seconds: float = 60.0,
        limit: int | None = None,
        max_records: int | None = None,
        max_entities: int | None = None,
        clock: Callable[[], float],
    ) -> None:
        if tick_seconds <= 0:
            raise ValueError("tick_seconds must be positive")
        self._tick = timedelta(seconds=tick_seconds)
        self._lateness = timedelta(seconds=lateness_seconds)
        self._slack = timedelta(seconds=history_slack_seconds)
        self._idle = idle_seconds
        self._history = history
        self._profiles = profiles
        self._profile_retry = profile_retry_seconds
        self._limit = limit
        self._budget = None if max_records is None else RecordBudget(max_records)
        self._max_entities = max_entities
        self._clock = clock
        self._entities: dict[Scope, _Entity] = {}
        self._cursors: dict[PartitionKey, _Cursor] = {}
        self._snapshots: dict[tuple[UUID, date], tuple[float, ProfileSnapshot | None]] = {}
        self.stats = TickStats()

    @property
    def entities(self) -> int:
        """Entities with a state or buffered records."""
        return len(self._entities)

    @property
    def held_records(self) -> int:
        """Records held by every entity state and buffer."""
        return sum(
            len(item.state) if item.state else len(item.buffer) for item in self._entities.values()
        )

    @property
    def budget(self) -> RecordBudget | None:
        """The records every state may hold together (None: unbounded)."""
        return self._budget

    def observe(
        self,
        network_id: UUID | None,
        scope: EntityScope,
        entity: str,
        record: FlowRecord,
        partition: PartitionKey,
        offset: int,
        now: float,
    ) -> None:
        """Hold one record of ``entity`` delivered at ``offset`` of ``partition``."""
        key = (network_id, entity)
        item = self._entities.get(key)
        if item is None:
            if self._max_entities is not None and len(self._entities) >= self._max_entities:
                self.stats.refused_entities += 1  # its stored events rebuild it later
                return
            item = self._entities[key] = _Entity(network_id, entity, scope, partition, now)
        item.partition, item.last_seen, item.scope = partition, now, scope
        if item.latest is None or record.event_time > item.latest:
            item.latest = record.event_time
        cursor = self._cursors.setdefault(partition, _Cursor())
        if cursor.next_tick is None:
            cursor.next_tick = tick_ceil(record.event_time, self._tick)
        cursor.holds.append((record.received_at, offset))
        if item.state is None:
            if record.event_id in item.buffer:
                return
            if (self._limit is not None and len(item.buffer) >= self._limit) or (
                self._budget is not None and not self._budget.take()
            ):
                self.stats.dropped_records += 1  # stored: the state's history has it
                return
            item.buffer[record.event_id] = record
            return
        admission = item.state.add(record)
        if admission is Admission.LATE:
            self.stats.late_records += 1
        elif admission is Admission.DROPPED:
            self.stats.dropped_records += 1

    def hold(self, partition: PartitionKey) -> int | None:
        """The first offset of ``partition`` an open tick still needs (None: nothing)."""
        cursor = self._cursors.get(partition)
        return None if cursor is None or not cursor.holds else cursor.holds[0][1]

    def _due(self, tick: datetime, newest: datetime, quiet: bool) -> bool:
        known_at = tick + self._lateness
        return newest >= known_at + self._lateness or (quiet and newest >= tick)

    async def close(
        self, watermarks: Mapping[PartitionKey, tuple[datetime | None, bool]]
    ) -> list[EntityWindowVector]:
        """Close every due tick: ``watermarks`` maps partitions to (newest receipt, quiet)."""
        vectors: list[EntityWindowVector] = []
        for partition, cursor in self._cursors.items():
            newest, quiet = watermarks.get(partition, (None, False))
            if newest is None or cursor.next_tick is None:
                continue
            members = [item for item in self._entities.values() if item.partition == partition]
            closed = False
            while self._due(cursor.next_tick, newest, quiet):
                tick = cursor.next_tick
                for item in members:
                    if item.latest is not None and item.latest > tick - ACTIVE_WINDOW:
                        vector = await self._observe_tick(item, tick, newest)
                        if vector is not None:
                            vectors.append(vector)
                cursor.next_tick = tick + self._tick
                known_at = tick + self._lateness
                while cursor.holds and cursor.holds[0][0] <= known_at:
                    cursor.holds.popleft()
                closed = True
            if closed:
                for item in members:
                    if item.state is not None:
                        item.state.compact(cursor.next_tick)
        return vectors

    async def _observe_tick(
        self, item: _Entity, tick: datetime, newest: datetime
    ) -> EntityWindowVector | None:
        at = ObservationPoint(host_id=item.entity, as_of=tick, known_at=tick + self._lateness)
        state = await self._ready(item, tick, newest)
        if not state.active(at):
            return None
        snapshot = await self._snapshot(item.network_id, tick)
        try:
            features = state.vector(at, snapshot)
        except IncompleteHistoryError:
            await self._extend(item, state, tick, newest)
            features = state.vector(at, snapshot)
        anchor = state.anchor(at)
        if anchor is None:  # unreachable: active means a known record in the active window
            return None
        ready = snapshot is not None and snapshot.ready(at.known_at)
        vector = EntityWindowVector.build(
            network_id=item.network_id,
            at=at,
            anchor_event_id=anchor.event_id,
            features=features,
            profile_day=snapshot.day if ready and snapshot is not None else None,
        )
        self.stats.windows += 1
        if not vector.complete:
            self.stats.incomplete += 1
        return vector

    async def _ready(self, item: _Entity, tick: datetime, newest: datetime) -> EntityWindowState:
        state = item.state
        if state is None:
            since = tick - BEACON_WINDOW - self._slack
            state = EntityWindowState(
                item.entity, complete_since=since, limit=self._limit, budget=self._budget
            )
            self._release_buffer(item)  # the state takes them again
            state.backfill(await self._records(item, since, newest), since=since)
            for record in item.buffer.values():
                state.add(record)
            item.buffer.clear()
            item.state = state
            self.stats.warmups += 1
        elif tick - BEACON_WINDOW < state.complete_since or tick - ONE_HOUR < state.full_since:
            await self._extend(item, state, tick, newest)
        return state

    async def _extend(
        self, item: _Entity, state: EntityWindowState, tick: datetime, newest: datetime
    ) -> None:
        since = tick - BEACON_WINDOW - self._slack
        state.backfill(await self._records(item, since, newest), since=since)
        self.stats.backfills += 1

    async def _records(self, item: _Entity, since: datetime, newest: datetime) -> list[FlowRecord]:
        events = await self._history(item.network_id, item.entity, since, newest)
        records = (flow_record(event, item.entity, item.scope) for event in events)
        return [record for record in records if record is not None]

    async def _snapshot(self, network_id: UUID | None, tick: datetime) -> ProfileSnapshot | None:
        if network_id is None or self._profiles is None:
            return None
        day = snapshot_day(tick)
        key = (network_id, day)
        now = self._clock()
        cached = self._snapshots.get(key)
        if cached is not None and (cached[1] is not None or now - cached[0] < self._profile_retry):
            return cached[1]
        snapshot = await self._profiles.snapshot(network_id, day)
        self._snapshots[key] = (now, snapshot)
        oldest = day - timedelta(days=SNAPSHOT_CACHE_DAYS)
        for stale in [key for key in self._snapshots if key[1] < oldest]:
            del self._snapshots[stale]
        return snapshot

    def forget(self, now: float) -> None:
        """Drop entities without records for ``idle_seconds`` that no open tick reads."""
        for key, item in list(self._entities.items()):
            cursor = self._cursors.get(item.partition)
            next_tick = None if cursor is None else cursor.next_tick
            inactive = (
                item.latest is None or next_tick is None or item.latest <= next_tick - ACTIVE_WINDOW
            )
            if inactive and now - item.last_seen >= self._idle:
                self._drop(key)

    def reset(self, partition: PartitionKey) -> None:
        """Forget a partition another consumer processed part of (its entities rebuild)."""
        self._cursors.pop(partition, None)
        for key in [key for key, item in self._entities.items() if item.partition == partition]:
            self._drop(key)

    def _release_buffer(self, item: _Entity) -> None:
        if self._budget is not None:
            self._budget.release(len(item.buffer))

    def _drop(self, key: Scope) -> None:
        item = self._entities.pop(key)
        if item.state is not None:
            item.state.release()
        self._release_buffer(item)
