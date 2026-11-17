"""The streaming form of feature set 5.0: one entity's records, windowed tick after tick.

:func:`~packages.features.windows.extract_entity_window` aggregates every window from
scratch. A sensor observes each active entity once per tick, so recomputing an hour (and
six hours of beaconing) every minute would cost each record sixty passes. The state keeps
one :class:`~packages.features.windows.WindowAggregate` per window (and one
:class:`~packages.features.windows.BeaconPairs`) and slides them forward: each record
enters and leaves each window once. It returns exactly what the reference returns for the
same records, observation point and snapshot (the tests compare both on random streams):

- Records become *known* in ``received_at`` order as observations move forward
  (``known_at``); only known records are aggregated. Windows cover ``(as_of - window,
  as_of]`` of event time, each ``event_id`` once.
- An observation that moves backwards is computed by scanning the held records instead,
  without disturbing the aggregates.
- **Horizons.** Beaconing reads six hours, but only outbound requests to external peers;
  every other feature reads one hour. The two kinds are held apart, so compaction drops
  the others past one hour: a busy server's state holds an hour of flows, not six. An
  observation reaching behind a horizon raises
  :class:`~packages.features.rolling.IncompleteHistoryError`: the caller loads the
  missing history and asks again.
- **Overflow** (as in :mod:`packages.features.rolling`): beyond ``limit`` records a new
  record's details are dropped and remembered as a constant-size span; observations
  whose windows may include it report ``window_state_complete = 0``.
"""

import heapq
from bisect import bisect_right, insort
from collections.abc import Iterable, Iterator, Sequence
from datetime import datetime, timedelta
from uuid import UUID

from packages.features.observation import ObservationPoint
from packages.features.rolling import Admission, DroppedSpan, IncompleteHistoryError
from packages.features.windows import (
    ACTIVE_WINDOW,
    BEACON_WINDOW,
    COUNT_WINDOWS,
    ONE_HOUR,
    BeaconPairs,
    FlowRecord,
    ProfileView,
    WindowAggregate,
    aggregate,
    beacon_pairs,
    window_features,
)


def _order(record: FlowRecord) -> tuple[datetime, datetime, UUID]:
    return record.event_time, record.received_at, record.event_id


def _time(record: FlowRecord) -> datetime:
    return record.event_time


def _between(held: Sequence[FlowRecord], after: datetime, until: datetime) -> Sequence[FlowRecord]:
    """Records with ``after < event_time <= until`` (``held`` is in event-time order)."""
    return held[bisect_right(held, after, key=_time) : bisect_right(held, until, key=_time)]


class _Slide:
    """One window's aggregate over the known records in ``(end - length, end]``."""

    __slots__ = ("aggregate", "beacons", "end", "length")

    def __init__(self, length: timedelta) -> None:
        self.length = length
        self.end: datetime | None = None
        self.aggregate = WindowAggregate()
        self.beacons = BeaconPairs()

    @property
    def is_beacon(self) -> bool:
        return self.length == BEACON_WINDOW

    def _add(self, record: FlowRecord) -> None:
        if self.is_beacon:
            self.beacons.add(record)
        else:
            self.aggregate.add(record)

    def _remove(self, record: FlowRecord) -> None:
        if self.is_beacon:
            self.beacons.remove(record)
        else:
            self.aggregate.remove(record)

    def admit(self, record: FlowRecord) -> None:
        """Count a record that just became known, if it falls in the window."""
        if self.end is not None and self.end - self.length < record.event_time <= self.end:
            self._add(record)

    def move_to(self, end: datetime, held: tuple[Sequence[FlowRecord], ...]) -> None:
        """Slide to ``end`` (never earlier than the current end)."""
        if self.end is not None and end - self.end < self.length:
            for records in held:
                for record in _between(records, self.end, end):
                    self._add(record)
                for record in _between(records, self.end - self.length, end - self.length):
                    self._remove(record)
        else:  # first position, or no overlap with the previous one
            self.aggregate, self.beacons = WindowAggregate(), BeaconPairs()
            for records in held:
                for record in _between(records, end - self.length, end):
                    self._add(record)
        self.end = end


class RecordBudget:
    """Records every window state of a process may hold together (Step 2.22).

    One budget is shared by the states (and the records buffered before a state exists)
    of one feature generator, so a flood of addresses cannot exhaust its memory: once it
    is used up, a record is dropped like one beyond a state's own limit, and the windows
    that may read it are incomplete (``window_state_complete = 0``).
    """

    def __init__(self, capacity: int) -> None:
        if capacity < 1:
            raise ValueError("capacity must be at least 1")
        self.capacity = capacity
        self.used = 0

    def take(self) -> bool:
        """Reserve one record; False when the budget is used up."""
        if self.used >= self.capacity:
            return False
        self.used += 1
        return True

    def release(self, count: int) -> None:
        """Return ``count`` records."""
        self.used = max(0, self.used - count)


class EntityWindowState:
    """The records of one entity, windowed (see the module docstring).

    Args:
        entity: The entity (``ip:<address>``).
        complete_since: The caller guarantees every record of the entity with an event
            time after this instant is added (from history or as it arrives).
        limit: Records held at most (None: unlimited); beyond it records are dropped.
    """

    def __init__(
        self,
        entity: str,
        *,
        complete_since: datetime,
        limit: int | None = None,
        budget: RecordBudget | None = None,
    ) -> None:
        if limit is not None and limit < 1:
            raise ValueError("limit must be at least 1")
        self.limit = limit
        self._budget = budget
        self._entity = entity
        self._beacon: list[FlowRecord] = []  # known beaconing records (six-hour horizon)
        self._other: list[FlowRecord] = []  # every other known record (one-hour horizon)
        self._unknown: list[tuple[datetime, UUID, FlowRecord]] = []
        self._ids: set[UUID] = set()
        self._complete_since = complete_since
        self._full_since = complete_since
        self._known_until: datetime | None = None
        self._dropped: DroppedSpan | None = None
        self._slides = tuple(_Slide(length) for length in (*COUNT_WINDOWS, BEACON_WINDOW))

    @property
    def entity(self) -> str:
        """The entity."""
        return self._entity

    @property
    def complete_since(self) -> datetime:
        """Beaconing records after this event time are held."""
        return self._complete_since

    @property
    def full_since(self) -> datetime:
        """Every record after this event time is held."""
        return self._full_since

    @property
    def dropped(self) -> DroppedSpan | None:
        """What an overflow dropped that may still matter (None: the state is exact)."""
        return self._dropped

    @property
    def known_until(self) -> datetime | None:
        """The latest ``known_at`` observed."""
        return self._known_until

    def __len__(self) -> int:
        """Records held, known or not yet known."""
        return len(self._ids)

    def add(self, record: FlowRecord) -> Admission:
        """Hold ``record`` (see :class:`~packages.features.rolling.Admission`)."""
        if record.event_id in self._ids:
            return Admission.DUPLICATE
        late = self._known_until is not None and record.received_at <= self._known_until
        horizon = self._complete_since if record.beacon_candidate else self._full_since
        if record.event_time <= horizon:  # no observation can read it any more
            return Admission.LATE if late else Admission.DUPLICATE
        if (self.limit is not None and len(self._ids) >= self.limit) or (
            self._budget is not None and not self._budget.take()
        ):
            self._dropped = (
                DroppedSpan(record.event_time, record.event_time, record.received_at, 1)
                if self._dropped is None
                else self._dropped.including(record)
            )
            return Admission.DROPPED
        self._ids.add(record.event_id)
        if late:
            self._make_known(record)
            return Admission.LATE
        heapq.heappush(self._unknown, (record.received_at, record.event_id, record))
        return Admission.ADDED

    def backfill(self, records: Iterable[FlowRecord], *, since: datetime) -> None:
        """Add history from the source of truth: every record after ``since`` received by now."""
        self._complete_since = min(self._complete_since, since)
        self._full_since = min(self._full_since, since)
        for record in records:
            self.add(record)

    def complete(self, at: ObservationPoint) -> bool:
        """Whether no dropped record may lie in ``at``'s windows (conservative)."""
        span = self._dropped
        return span is None or (
            at.known_at < span.first_received_at
            or at.as_of < span.first_event_time
            or at.as_of - BEACON_WINDOW >= span.last_event_time
        )

    def vector(self, at: ObservationPoint, snapshot: ProfileView | None) -> dict[str, int | float]:
        """Feature set 5.0 of the entity at ``at``.

        Raises:
            ValueError: If ``at`` observes another entity.
            IncompleteHistoryError: If a window reaches behind a horizon.
        """
        if at.host_id != self._entity:
            raise ValueError("the observation is for another entity")
        if (
            at.as_of - BEACON_WINDOW < self._complete_since
            or at.as_of - ONE_HOUR < self._full_since
        ):
            raise IncompleteHistoryError(self._entity, at.as_of - BEACON_WINDOW)
        known_until = self._learn_until(at.known_at)
        complete = self.complete(at)
        ends = [slide.end for slide in self._slides if slide.end is not None]
        if at.known_at < known_until or any(at.as_of < end for end in ends):
            pool = self._scan(at, BEACON_WINDOW)
            windows = {length: aggregate(self._scan(at, length)) for length in COUNT_WINDOWS}
            return window_features(windows, beacon_pairs(pool), at, snapshot, complete=complete)
        held = (self._beacon, self._other)
        for slide in self._slides:
            slide.move_to(at.as_of, held)
        slides = {slide.length: slide for slide in self._slides}
        windows = {length: slides[length].aggregate for length in COUNT_WINDOWS}
        return window_features(
            windows, slides[BEACON_WINDOW].beacons, at, snapshot, complete=complete
        )

    def _known(self, at: ObservationPoint, length: timedelta) -> Iterator[FlowRecord]:
        for records in (self._beacon, self._other):
            for record in _between(records, at.as_of - length, at.as_of):
                if record.received_at <= at.known_at:
                    yield record

    def _scan(self, at: ObservationPoint, length: timedelta) -> list[FlowRecord]:
        self._learn_until(at.known_at)
        return list(self._known(at, length))

    def active(self, at: ObservationPoint) -> bool:
        """Whether the entity has a known record in ``at``'s active window."""
        return next(iter(self._scan(at, ACTIVE_WINDOW)), None) is not None

    def anchor(self, at: ObservationPoint) -> FlowRecord | None:
        """The latest known record of the active window."""
        return max(self._scan(at, ACTIVE_WINDOW), key=_order, default=None)

    def _learn_until(self, known_at: datetime) -> datetime:
        if self._known_until is None or known_at > self._known_until:
            while self._unknown and self._unknown[0][0] <= known_at:
                self._make_known(heapq.heappop(self._unknown)[2])
            self._known_until = known_at
        return self._known_until

    def _make_known(self, record: FlowRecord) -> None:
        insort(self._beacon if record.beacon_candidate else self._other, record, key=_order)
        for slide in self._slides:
            slide.admit(record)

    def release(self) -> None:
        """Return every held record to the budget (the state is being dropped)."""
        if self._budget is not None:
            self._budget.release(len(self._ids))
        self._budget = None

    def compact(self, before: datetime) -> int:
        """Forget what no observation at or after ``before`` reads; returns how many records.

        Beaconing records at or before ``before - 6 h`` and the others at or before
        ``before - 1 h`` go (never one a window still holds); observations before
        ``before`` become impossible.
        """
        removed = 0
        for records, length in ((self._beacon, BEACON_WINDOW), (self._other, ONE_HOUR)):
            starts = [
                slide.end - slide.length
                for slide in self._slides
                if slide.end is not None and slide.length <= length
            ]
            cutoff = min(before - length, *starts) if starts else before - length
            cut = bisect_right(records, cutoff, key=_time)
            for record in records[:cut]:
                self._ids.discard(record.event_id)
            del records[:cut]
            removed += cut
            if self._budget is not None:
                self._budget.release(cut)
            if length == BEACON_WINDOW:
                self._complete_since = max(self._complete_since, cutoff)
            else:
                self._full_since = max(self._full_since, cutoff)
        if self._dropped is not None and self._complete_since >= self._dropped.last_event_time:
            self._dropped = None
        return removed

    def records(self) -> Sequence[FlowRecord]:
        """The known records, in event-time order (for diagnostics and tests)."""
        return tuple(sorted((*self._beacon, *self._other), key=_order))
