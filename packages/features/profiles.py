"""Entity profiles: what each internal address did, day by day (feature set 5.0 novelty).

docs/PHASE2_UNIVERSITY_PLAN.md Step 2.20-d. The novelty features of set 5.0 compare an
entity's last hour with its own past: peers, services it used, services it answered. A
*daily profile* holds, for one entity and one UTC day, the exact sets of that day, each
capped (``PROFILE_MAX_*``; beyond a cap the profile keeps the smallest values and is
*saturated*). A *snapshot* is the union of a network's daily profiles over
``PROFILE_DAYS`` days, with each destination's *popularity*: how many of the network's
entities contacted it.

Rules that fix every value (part of the 5.0 contract):

- The daily profile of day ``X`` reads the entity's records (requests and replies) with an
  event time in ``[X, X + 1 day)`` received before ``X + 1 day + PROFILE_RECEIPT_GRACE``.
  A request's service is *listening* when it was answered that day (the window rule of
  :mod:`packages.features.windows`, over the day).
- A vector at ``as_of`` uses the snapshot of day :func:`snapshot_day` (``as_of`` minus
  ``PROFILE_CUTOVER``, the previous day): days ``X - PROFILE_DAYS + 1`` to ``X``.
- That snapshot is *ready* for a vector whose ``known_at`` is at or after its ``built_at``,
  when it covers at least ``PROFILE_MIN_DAYS`` processed days. An entity whose profile is
  saturated on any day, or whose union of peers exceeds ``PROFILE_SATURATION``, has no
  judged novelty (a NAT gateway, a resolver).

Everything is pure; :class:`DailyProfileBuilder` gives the same profile whatever the order
of its input, so the daily job, the backfill and offline evaluation agree.
"""

import hashlib
import heapq
import json
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date, datetime, time, timedelta, timezone
from ipaddress import ip_address
from types import MappingProxyType
from typing import Any, Final, Self

from packages.events.canonical import NetworkProtocol
from packages.features.windows import (
    EMPTY_PROFILE,
    EntityProfile,
    FlowKey,
    FlowRecord,
    IpAddress,
    Service,
)

PROFILE_DAYS: Final = 14
PROFILE_MIN_DAYS: Final = 7
PROFILE_CUTOVER: Final = timedelta(hours=1)
PROFILE_RECEIPT_GRACE: Final = timedelta(minutes=30)
PROFILE_MAX_PEERS: Final = 2_000
PROFILE_MAX_SERVICES: Final = 500
PROFILE_MAX_LISTENING: Final = 200
PROFILE_SATURATION: Final = 10_000
"""An entity whose peers over the snapshot days exceed this is saturated."""
ONE_DAY: Final = timedelta(days=1)


def day_start(day: date) -> datetime:
    """Midnight UTC of ``day``."""
    return datetime.combine(day, time(), tzinfo=timezone.utc)  # noqa: UP017 - explicit UTC


def snapshot_day(as_of: datetime) -> date:
    """The last day of the snapshot a vector at ``as_of`` uses."""
    return (as_of - PROFILE_CUTOVER).astimezone(timezone.utc).date() - ONE_DAY  # noqa: UP017


def snapshot_days(day: date) -> tuple[date, ...]:
    """The days the snapshot of ``day`` covers, oldest first."""
    return tuple(day - timedelta(days=offset) for offset in range(PROFILE_DAYS - 1, -1, -1))


def _address_key(address: IpAddress) -> tuple[int, int]:
    return address.version, int(address)


def _service_key(service: Service) -> tuple[str, int]:
    return service[0].value, service[1]


class _Bounded[T]:
    """The ``cap`` smallest distinct values seen, whatever their order; ``saturated`` beyond."""

    __slots__ = ("_cap", "_heap", "_key", "_values", "saturated")

    def __init__(self, cap: int, key: Callable[[T], Any]) -> None:
        self._cap = cap
        self._key = key
        self._values: set[T] = set()
        self._heap: list[tuple[Any, T]] = []  # max-heap by negated key
        self.saturated = False

    def add(self, value: T) -> None:
        if value in self._values:
            return
        if len(self._values) < self._cap:
            self._values.add(value)
            heapq.heappush(self._heap, (_Negated(self._key(value)), value))
            return
        self.saturated = True
        largest = self._heap[0]
        if self._key(value) < largest[0].key:
            heapq.heapreplace(self._heap, (_Negated(self._key(value)), value))
            self._values.discard(largest[1])
            self._values.add(value)

    def frozen(self) -> frozenset[T]:
        return frozenset(self._values)


@dataclass(frozen=True, slots=True, order=False)
class _Negated:
    key: Any

    def __lt__(self, other: "_Negated") -> bool:
        return bool(self.key > other.key)


@dataclass(frozen=True, slots=True)
class DailyProfile:
    """One entity's day (see the module docstring)."""

    entity: str
    day: date
    peers: frozenset[IpAddress]
    services: frozenset[Service]
    listening: frozenset[Service]
    saturated: bool
    requests: int
    sent: int
    received: int

    def to_json(self) -> dict[str, object]:
        """The stored form (``entity_daily_profiles.profile``), sorted for a stable checksum."""
        return {
            "peers": [peer.compressed for peer in sorted(self.peers, key=_address_key)],
            "services": [f"{p.value}/{n}" for p, n in sorted(self.services, key=_service_key)],
            "listening": [f"{p.value}/{n}" for p, n in sorted(self.listening, key=_service_key)],
            "saturated": self.saturated,
            "requests": self.requests,
            "sent": self.sent,
            "received": self.received,
        }

    @classmethod
    def from_json(cls, entity: str, day: date, payload: Mapping[str, Any]) -> Self:
        """Read the stored form.

        Raises:
            ValueError: When the payload is not a daily profile.
        """
        try:
            return cls(
                entity=entity,
                day=day,
                peers=frozenset(ip_address(value) for value in payload["peers"]),
                services=frozenset(_service(value) for value in payload["services"]),
                listening=frozenset(_service(value) for value in payload["listening"]),
                saturated=bool(payload["saturated"]),
                requests=int(payload["requests"]),
                sent=int(payload["sent"]),
                received=int(payload["received"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError("not a daily profile") from error


def _service(text: str) -> Service:
    protocol, _, port = text.partition("/")
    return NetworkProtocol(protocol), int(port)


@dataclass(slots=True)
class _Day:
    peers: _Bounded[IpAddress] = field(
        default_factory=lambda: _Bounded(PROFILE_MAX_PEERS, _address_key)
    )
    services: _Bounded[Service] = field(
        default_factory=lambda: _Bounded(PROFILE_MAX_SERVICES, _service_key)
    )
    replies: set[FlowKey] = field(default_factory=set)
    answered: set[FlowKey] = field(default_factory=set)
    inbound: dict[FlowKey, Service] = field(default_factory=dict)
    seen: set[object] = field(default_factory=set)
    requests: int = 0
    sent: int = 0
    received: int = 0


class DailyProfileBuilder:
    """Builds every entity's profile of one day from its records, in any order."""

    def __init__(self, day: date) -> None:
        self.day = day
        self._start = day_start(day)
        self._end = self._start + ONE_DAY
        self._receipt_end = self._end + PROFILE_RECEIPT_GRACE
        self._days: dict[str, _Day] = {}

    def add(self, entity: str, record: FlowRecord) -> bool:
        """Count ``record`` of ``entity`` if it belongs to the day; returns whether it did."""
        if not (
            self._start <= record.event_time < self._end and record.received_at < self._receipt_end
        ):
            return False
        state = self._days.setdefault(entity, _Day())
        if record.event_id in state.seen:
            return False
        state.seen.add(record.event_id)
        state.sent += record.sent or 0
        state.received += record.received or 0
        if record.reply:
            state.replies.add(record.key)
            return True
        state.requests += 1
        service = record.service
        if record.outbound:
            state.peers.add(record.peer)
            if service is not None:
                state.services.add(service)
        elif service is not None:
            state.inbound[record.key] = service
            if not record.unidirectional and record.answered(state.replies):
                state.answered.add(record.key)
        return True

    def build(self) -> dict[str, DailyProfile]:
        """Every entity's profile of the day."""
        profiles: dict[str, DailyProfile] = {}
        for entity, state in self._days.items():
            listening = _Bounded[Service](PROFILE_MAX_LISTENING, _service_key)
            for key, service in state.inbound.items():
                if key in state.answered or key in state.replies:
                    listening.add(service)
            profiles[entity] = DailyProfile(
                entity=entity,
                day=self.day,
                peers=state.peers.frozen(),
                services=state.services.frozen(),
                listening=listening.frozen(),
                saturated=state.peers.saturated or state.services.saturated or listening.saturated,
                requests=state.requests,
                sent=state.sent,
                received=state.received,
            )
        return profiles


def profiles_checksum(profiles: Iterable[DailyProfile]) -> str:
    """SHA-256 of a day's profiles in canonical form (recorded with the day)."""
    digest = hashlib.sha256()
    for profile in sorted(profiles, key=lambda item: item.entity):
        line = json.dumps(
            [profile.entity, profile.to_json()], sort_keys=True, separators=(",", ":")
        )
        digest.update(line.encode())
        digest.update(b"\n")
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class ProfileSnapshot:
    """A network's profiles over the snapshot days (a ``windows.ProfileView``)."""

    day: date
    built_at: datetime
    days_covered: int
    entities: Mapping[str, EntityProfile]
    popular: Mapping[IpAddress, int]

    def ready(self, known_at: datetime) -> bool:
        """Built by ``known_at`` and covering at least ``PROFILE_MIN_DAYS`` processed days."""
        return self.built_at <= known_at and self.days_covered >= PROFILE_MIN_DAYS

    def profile(self, entity: str) -> EntityProfile:
        """The entity's union profile."""
        return self.entities.get(entity, EMPTY_PROFILE)

    def popularity(self, destination: IpAddress) -> int:
        """Entities of the network that contacted ``destination`` over the snapshot days."""
        return self.popular.get(destination, 0)


def combine(
    dailies: Iterable[DailyProfile], *, day: date, built_at: datetime, days_covered: int
) -> ProfileSnapshot:
    """The snapshot of ``day`` from the daily profiles of its days (others are ignored)."""
    covered = set(snapshot_days(day))
    peers: dict[str, set[IpAddress]] = {}
    services: dict[str, set[Service]] = {}
    listening: dict[str, set[Service]] = {}
    saturated: set[str] = set()
    for daily in dailies:
        if daily.day not in covered:
            continue
        peers.setdefault(daily.entity, set()).update(daily.peers)
        services.setdefault(daily.entity, set()).update(daily.services)
        listening.setdefault(daily.entity, set()).update(daily.listening)
        if daily.saturated:
            saturated.add(daily.entity)
    popularity: Counter[IpAddress] = Counter()
    profiles: dict[str, EntityProfile] = {}
    for entity, seen in peers.items():
        popularity.update(seen)
        profiles[entity] = EntityProfile(
            peers=frozenset(seen),
            services=frozenset(services[entity]),
            listening=frozenset(listening[entity]),
            saturated=entity in saturated or len(seen) > PROFILE_SATURATION,
        )
    return ProfileSnapshot(
        day=day,
        built_at=built_at,
        days_covered=days_covered,
        entities=MappingProxyType(profiles),
        popular=MappingProxyType(dict(popularity)),
    )
