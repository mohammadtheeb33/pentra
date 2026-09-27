"""Rolling per-host feature state: the incremental, streaming form of the feature set.

:func:`~packages.features.extract_feature_vector` recomputes every window from scratch,
at a cost proportional to the events in the window, for each vector. A stream scores
every event, so a busy host would cost quadratic time. :class:`HostFeatureState` keeps,
per window length, running aggregates (counts, sums and value multiplicities) of the
events in the window, and moves each window forward by adding the events that enter it
and removing those that leave it. Each event enters and leaves each window once.

It returns exactly what :func:`~packages.features.extract_feature_vector` returns for the
same events and observation point; the tests compare both on random streams:

- Events become *known* in ``received_at`` order as observations move forward
  (``known_at``). Only known events are aggregated, so nothing received after
  ``known_at`` contributes.
- Windows cover ``(as_of - window, as_of]`` of event time, as in
  :func:`~packages.features.window_events`, and each ``event_id`` counts once.
- An observation that moves backwards (an event older than the last observation) is
  computed by scanning the retained events instead, without disturbing the aggregates.
- The state holds the host's history after :attr:`HostFeatureState.complete_since`. An
  observation whose longest window starts earlier raises :class:`IncompleteHistoryError`:
  the caller loads the missing history (:meth:`HostFeatureState.backfill`) and asks
  again. Nothing is ever computed from partial history.
"""

import heapq
from bisect import bisect_right, insort
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Final, Self
from uuid import UUID

from packages.events.canonical import CanonicalEvent, NetworkProtocol
from packages.features import functions
from packages.features.catalog import (
    FEATURE_CATALOG,
    FEATURE_SET_VERSION,
    MAX_AGGREGATION_WINDOW,
)
from packages.features.extractor import (
    CALENDAR_FUNCTIONS,
    WINDOWED_FUNCTIONS,
    WindowedFeatureFunction,
)
from packages.features.observation import ObservationPoint, event_time
from packages.features.vector import FeatureVector

type IpAddress = IPv4Address | IPv6Address

WINDOW_LENGTHS: Final[tuple[timedelta, ...]] = tuple(
    sorted({spec.aggregation_window for spec in FEATURE_CATALOG if spec.aggregation_window})
)
"""The distinct window lengths of the feature set; one set of aggregates each."""


class IncompleteHistoryError(Exception):
    """The state lacks history that an observation's windows need.

    Attributes:
        host_id: The host.
        needed_since: Load the host's events after this event time, then retry.
    """

    def __init__(self, host_id: str, needed_since: datetime) -> None:
        self.host_id = host_id
        self.needed_since = needed_since
        super().__init__("the host's history does not reach back to the window start")


class Admission(StrEnum):
    """What :meth:`HostFeatureState.add` did with an event."""

    ADDED = "added"
    """New; it becomes known when an observation's ``known_at`` reaches its receipt."""
    DUPLICATE = "duplicate"
    """Its ``event_id`` is already held; ignored."""
    LATE = "late"
    """New, but received no later than an observation already made: that observation
    missed it. It is known from now on."""


@dataclass(frozen=True, slots=True)
class EventRecord:
    """What the feature set needs from one event, classified once.

    Attributes:
        event_id: Deduplication key.
        event_time: Position on the feature timeline (:func:`event_time`).
        received_at: When ADIS received the event.
        login: ``None`` unless a login attempt; then whether it succeeded.
        connection: Whether it is a connection.
        spawn: Whether it is a process start.
        process_name: Name of a process event of any type.
        source_ip: ``src_ip`` of a login attempt or connection.
        destination: ``(protocol, dst_port)`` of a connection with ports.
        bytes_sent: ``bytes_sent`` of a connection, if reported.
        bytes_received: ``bytes_received`` of a connection, if reported.
    """

    event_id: UUID
    event_time: datetime
    received_at: datetime
    login: bool | None = None
    connection: bool = False
    spawn: bool = False
    process_name: str | None = None
    source_ip: IpAddress | None = None
    destination: tuple[NetworkProtocol, int] | None = None
    bytes_sent: int | None = None
    bytes_received: int | None = None

    @classmethod
    def of(cls, event: CanonicalEvent) -> Self:
        """Classify ``event`` with the same predicates as the feature functions."""
        record = cls(event.event_id, event_time(event), event.received_at)
        if functions.is_login_attempt(event):
            return replace(record, login=event.success, source_ip=event.src_ip)
        if functions.is_connection(event):
            return replace(
                record,
                connection=True,
                source_ip=event.src_ip,
                destination=None if event.dst_port is None else (event.protocol, event.dst_port),
                bytes_sent=event.bytes_sent,
                bytes_received=event.bytes_received,
            )
        if functions.is_process_event(event):
            return replace(
                record, spawn=functions.is_process_spawn(event), process_name=event.process_name
            )
        return record


def _tally[T](counter: Counter[T], value: T | None, sign: int) -> None:
    if value is None:
        return
    remaining = counter[value] + sign
    if remaining:
        counter[value] = remaining
    else:
        del counter[value]


class _WindowStats:
    """Aggregates of the events in one window; supports adding and removing events."""

    __slots__ = (
        "bytes_received",
        "bytes_sent",
        "connections",
        "destinations",
        "events",
        "failed_logins",
        "process_names",
        "source_ips",
        "spawns",
        "successful_logins",
    )

    def __init__(self) -> None:
        self.events = 0
        self.failed_logins = 0
        self.successful_logins = 0
        self.connections = 0
        self.spawns = 0
        self.bytes_sent = 0
        self.bytes_received = 0
        self.source_ips: Counter[IpAddress] = Counter()
        self.destinations: Counter[tuple[NetworkProtocol, int]] = Counter()
        self.process_names: Counter[str] = Counter()

    def add(self, record: EventRecord) -> None:
        self._apply(record, 1)

    def remove(self, record: EventRecord) -> None:
        self._apply(record, -1)

    def _apply(self, record: EventRecord, sign: int) -> None:
        self.events += sign
        if record.login is True:
            self.successful_logins += sign
        elif record.login is False:
            self.failed_logins += sign
        self.connections += sign * record.connection
        self.spawns += sign * record.spawn
        self.bytes_sent += sign * (record.bytes_sent or 0)
        self.bytes_received += sign * (record.bytes_received or 0)
        _tally(self.source_ips, record.source_ip, sign)
        _tally(self.destinations, record.destination, sign)
        _tally(self.process_names, record.process_name, sign)


_READERS: Final[
    Mapping[WindowedFeatureFunction, Callable[[_WindowStats, timedelta], int | float]]
] = {
    functions.failed_logins: lambda stats, _: stats.failed_logins,
    functions.successful_logins: lambda stats, _: stats.successful_logins,
    functions.unique_source_ips: lambda stats, _: len(stats.source_ips),
    functions.unique_destination_ports: lambda stats, _: len(stats.destinations),
    functions.connection_count: lambda stats, _: stats.connections,
    functions.bytes_sent: lambda stats, _: stats.bytes_sent,
    functions.bytes_received: lambda stats, _: stats.bytes_received,
    functions.process_spawn_count: lambda stats, _: stats.spawns,
    functions.unique_processes: lambda stats, _: len(stats.process_names),
    functions.event_rate: lambda stats, window: functions.rate_per_minute(stats.events, window),
}
"""How each windowed feature function reads its value from the window's aggregates."""


def _record_time(record: EventRecord) -> datetime:
    return record.event_time


def _order(record: EventRecord) -> tuple[datetime, datetime, UUID]:
    return record.event_time, record.received_at, record.event_id


def _between(
    known: Sequence[EventRecord], after: datetime, until: datetime
) -> Sequence[EventRecord]:
    """Known events with ``after < event_time <= until`` (``known`` is in event-time order)."""
    return known[
        bisect_right(known, after, key=_record_time) : bisect_right(known, until, key=_record_time)
    ]


class _SlidingWindow:
    """Aggregates of the known events in ``(end - length, end]``; ``end`` only moves forward."""

    __slots__ = ("end", "length", "stats")

    def __init__(self, length: timedelta) -> None:
        self.length = length
        self.stats = _WindowStats()
        self.end: datetime | None = None

    def admit(self, record: EventRecord) -> None:
        """Count an event that just became known, if it falls in the window."""
        if self.end is not None and self.end - self.length < record.event_time <= self.end:
            self.stats.add(record)

    def move_to(self, end: datetime, known: Sequence[EventRecord]) -> None:
        """Slide to ``end`` (not earlier than the current end)."""
        if self.end is not None and end - self.end < self.length:
            for record in _between(known, self.end, end):
                self.stats.add(record)
            for record in _between(known, self.end - self.length, end - self.length):
                self.stats.remove(record)
        else:  # first position, or no overlap with the previous one
            self.stats = _WindowStats()
            for record in _between(known, end - self.length, end):
                self.stats.add(record)
        self.end = end


class HostFeatureState:
    """The rolling feature state of one host.

    Args:
        host_id: The host.
        complete_since: The caller guarantees that every event of the host with an event
            time after this instant will be added (from history or as it arrives).
    """

    def __init__(self, host_id: str, *, complete_since: datetime) -> None:
        self._host_id = host_id
        self._complete_since = complete_since
        self._known: list[EventRecord] = []
        self._unknown: list[tuple[datetime, UUID, EventRecord]] = []
        self._ids: set[UUID] = set()
        self._known_until: datetime | None = None
        self._windows = tuple(_SlidingWindow(length) for length in WINDOW_LENGTHS)

    @property
    def host_id(self) -> str:
        """The host."""
        return self._host_id

    @property
    def complete_since(self) -> datetime:
        """History after this event time is held; observations cannot look further back."""
        return self._complete_since

    @property
    def known_until(self) -> datetime | None:
        """The latest ``known_at`` observed so far."""
        return self._known_until

    def __len__(self) -> int:
        """Events held, known or not yet known."""
        return len(self._ids)

    def add(self, record: EventRecord) -> Admission:
        """Hold ``record``; see :class:`Admission`."""
        if record.event_id in self._ids:
            return Admission.DUPLICATE
        self._ids.add(record.event_id)
        if self._known_until is not None and record.received_at <= self._known_until:
            self._make_known(record)
            return Admission.LATE
        heapq.heappush(self._unknown, (record.received_at, record.event_id, record))
        return Admission.ADDED

    def backfill(self, records: Iterable[EventRecord], *, since: datetime) -> None:
        """Add the host's history loaded from the source of truth.

        ``records`` must hold every event of the host with an event time after ``since``
        that was received by then; events already held are skipped. Afterwards
        observations may reach back to ``since``.
        """
        for record in records:
            self.add(record)
        self._complete_since = min(self._complete_since, since)

    def vector(self, at: ObservationPoint) -> FeatureVector:
        """The feature vector of the host at ``at``.

        Raises:
            ValueError: If ``at`` observes another host.
            IncompleteHistoryError: If the longest window starts before
                :attr:`complete_since`.
        """
        if at.host_id != self._host_id:
            raise ValueError("the observation is for another host")
        window_start = at.as_of - MAX_AGGREGATION_WINDOW
        if window_start < self._complete_since:
            raise IncompleteHistoryError(self._host_id, window_start)
        known_until = self._learn_until(at.known_at)
        ends = [window.end for window in self._windows if window.end is not None]
        if at.known_at < known_until or any(at.as_of < end for end in ends):
            return _vector(at, self._scan(at))
        for window in self._windows:
            window.move_to(at.as_of, self._known)
        return _vector(at, {window.length: window.stats for window in self._windows})

    def compact(self, before: datetime) -> int:
        """Forget known events at or before ``before``; returns how many.

        ``before`` is lowered as needed so that no window loses an event it holds.
        Afterwards observations cannot reach back further than ``before``.
        """
        starts = [window.end - window.length for window in self._windows if window.end]
        cutoff = min(before, *starts) if starts else before
        if cutoff <= self._complete_since:
            return 0
        cut = bisect_right(self._known, cutoff, key=_record_time)
        for record in self._known[:cut]:
            self._ids.discard(record.event_id)
        del self._known[:cut]
        self._complete_since = cutoff
        return cut

    def _learn_until(self, known_at: datetime) -> datetime:
        if self._known_until is None or known_at > self._known_until:
            while self._unknown and self._unknown[0][0] <= known_at:
                self._make_known(heapq.heappop(self._unknown)[2])
            self._known_until = known_at
        return self._known_until

    def _make_known(self, record: EventRecord) -> None:
        insort(self._known, record, key=_order)
        for window in self._windows:
            window.admit(record)

    def _scan(self, at: ObservationPoint) -> dict[timedelta, _WindowStats]:
        """Aggregates computed from scratch, for observations behind the windows."""
        scanned: dict[timedelta, _WindowStats] = {}
        for length in WINDOW_LENGTHS:
            stats = _WindowStats()
            for record in _between(self._known, at.as_of - length, at.as_of):
                if record.received_at <= at.known_at:
                    stats.add(record)
            scanned[length] = stats
        return scanned


def _vector(at: ObservationPoint, stats: Mapping[timedelta, _WindowStats]) -> FeatureVector:
    values: dict[str, int | float] = {}
    for spec in FEATURE_CATALOG:
        window = spec.aggregation_window
        if window is None:
            values[spec.name] = CALENDAR_FUNCTIONS[spec.name](at)
        else:
            values[spec.name] = _READERS[WINDOWED_FUNCTIONS[spec.name]](stats[window], window)
    return FeatureVector.model_validate(
        {
            "feature_set_version": FEATURE_SET_VERSION,
            "host_id": at.host_id,
            "as_of": at.as_of,
            "known_at": at.known_at,
            **values,
        }
    )
