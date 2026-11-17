"""Ingest counters: exact one-minute activity of a scope that no state limit can affect.

docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.10-c (Degraded Detection). When a host's rolling
state overflows, its windowed features become lower bounds and fusion stops using them
for models; the detection must not go blind at the moment traffic surges. These counters
are updated for every event before its details are kept or dropped, cost a fixed ring of
one-second buckets per scope, and have an exact offline definition:

    the scope's events whose ``received_at`` second lies in the 60 whole seconds before
    the observed event's ``received_at`` second.

Receipt time is monotone per partition (up to the allowed lateness), so the counters need
no reordering; the observed event's own second is excluded, so nothing received after it
counts. The caller counts each event once (the feature generator skips duplicates before
counting) and warms a new scope's counters from its stored history. Known differences
from :func:`ingest_counts`, both counted: an event delivered after its partition's
watermark (``late``) is missing online, and a redelivered event whose details an
overflowing state dropped may count twice (an over-count, which can only raise an
activity signal that accuses nobody).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from packages.events.canonical import CanonicalEvent
from packages.features.classify import is_connection, is_login_attempt

WINDOW_SECONDS: Final = 60


@dataclass(frozen=True, slots=True)
class IngestCounts:
    """One minute of a scope's received telemetry."""

    events: int = 0
    connections: int = 0
    connection_bytes: int = 0
    failed_logins: int = 0

    def __add__(self, other: "IngestCounts") -> "IngestCounts":
        return IngestCounts(
            self.events + other.events,
            self.connections + other.connections,
            self.connection_bytes + other.connection_bytes,
            self.failed_logins + other.failed_logins,
        )

    def as_dict(self) -> dict[str, int]:
        """JSON form, stored with incomplete vectors."""
        return {
            "events": self.events,
            "connections": self.connections,
            "connection_bytes": self.connection_bytes,
            "failed_logins": self.failed_logins,
        }


def _second(moment: datetime) -> int:
    return int(moment.timestamp() // 1)


def counts_of(event: CanonicalEvent) -> IngestCounts:
    """What one event adds."""
    if is_connection(event):
        sent, received = event.bytes_sent or 0, event.bytes_received or 0
        return IngestCounts(events=1, connections=1, connection_bytes=sent + received)
    if is_login_attempt(event) and event.success is False:
        return IngestCounts(events=1, failed_logins=1)
    return IngestCounts(events=1)


def ingest_counts(events: Iterable[CanonicalEvent], received_at: datetime) -> IngestCounts:
    """The reference: counters of ``events`` for an event received at ``received_at``."""
    current = _second(received_at)
    total = IngestCounts()
    seen: set[object] = set()
    for event in events:
        if event.event_id in seen:
            continue
        seen.add(event.event_id)
        if current - WINDOW_SECONDS <= _second(event.received_at) < current:
            total += counts_of(event)
    return total


class IngestCounters:
    """The online form for one scope: a ring of one-second buckets.

    Args:
        retention_seconds: Buckets kept behind the newest receipt; at least the window
            plus the allowed lateness, so every pending event can still be read.
    """

    def __init__(self, *, retention_seconds: int) -> None:
        if retention_seconds < WINDOW_SECONDS:
            raise ValueError("retention must cover at least the one-minute window")
        self._retention = retention_seconds
        self._buckets: dict[int, IngestCounts] = {}
        self._newest: int | None = None

    def add(self, event: CanonicalEvent) -> None:
        """Count ``event``; the caller passes each event once."""
        second = _second(event.received_at)
        if self._newest is not None and second < self._newest - self._retention:
            return  # older than anything still readable
        self._buckets[second] = self._buckets.get(second, IngestCounts()) + counts_of(event)
        if self._newest is None or second > self._newest:
            self._newest = second
            self._prune(second)

    def read(self, received_at: datetime) -> IngestCounts:
        """The counters for an event received at ``received_at``."""
        current = _second(received_at)
        total = IngestCounts()
        for second in range(current - WINDOW_SECONDS, current):
            bucket = self._buckets.get(second)
            if bucket is not None:
                total += bucket
        return total

    def _prune(self, newest: int) -> None:
        horizon = newest - self._retention
        for second in [second for second in self._buckets if second < horizon]:
            del self._buckets[second]

    def __len__(self) -> int:
        """Buckets held (bounded by the retention)."""
        return len(self._buckets)
