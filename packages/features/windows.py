"""Feature set 5.0: behavioral windows of one internal address of a sensor network.

docs/PHASE2_UNIVERSITY_PLAN.md Step 2.20. Feature sets 1.0 to 4.0 describe a host when one
of its events arrives: one vector per event, windows of at most five minutes. A NetFlow
exporter sees thousands of flows a minute and attacks that unfold over hours (slow scans,
beaconing, staged exfiltration). Feature set 5.0 describes an *entity* (an internal
address, :mod:`packages.features.entity`) at a *tick*: one vector per active entity per
tick, with windows of one minute, five minutes, one hour and, for beaconing, six hours.

The definitions are a versioned contract, like the earlier sets: names carry their
windows, and every constant below changes the values, so changing one needs a new version.

**Records.** Each flow is oriented (:func:`~packages.features.entity.orient`) and seen by
each of its internal endpoints as a :class:`FlowRecord`: *outbound* when the entity
initiated it, *inbound* when a peer did. A unidirectional reply record is kept as a
*reply*: it carries the bytes of the answer and answers its request, but is no flow of
its own (counts count requests only; byte sums count both).

**Failed and answered.** A request is *answered* in a window when it reports bytes back
to its initiator (a bidirectional record) or when a reply with the same key (protocol,
addresses, ports) lies in the same window (unidirectional records). It is *failed* when
the record is bidirectional and reports no bytes back, or unidirectional with no reply in
the window. A bidirectional record without the counter is neither.

**External.** Outside the network's registered ranges, not merely outside RFC 1918.

**Novelty** compares the last hour with the entity's profile of the previous
``PROFILE_DAYS`` days (:mod:`packages.features.profiles`); without a ready profile, or for
a saturated entity, every novelty feature is 0 and ``profile_complete`` is 0.

**Beaconing.** For each *pair* (peer, protocol, port) of the entity's outbound requests in
six hours to an external peer that is not popular (popularity at least
``RARE_DESTINATION_MAX_ENTITIES`` in a ready profile snapshot), with between
``BEACON_MIN_FLOWS`` and ``BEACON_MAX_FLOWS`` requests: ``regularity = 1 - min(1,
MAD(gaps) / median(gaps))`` (0 when the median gap is 0), ``size_stability = 1 - min(1,
MAD(bytes) / max(median(bytes), 1))`` over the bytes the entity sent, ``coverage = min(1,
(last - first) / 6 h)``, and ``score = regularity * (0.5 + 0.5 * size_stability) *
coverage``. ``beacon_score_6h`` is the highest score; with more than ``BEACON_MAX_PAIRS``
pairs, none is scored.

Everything is pure: :func:`extract_entity_window` (the reference), the streaming state
(:mod:`packages.features.window_state`) and offline evaluation compute the same values.
"""

from bisect import bisect_left, insort
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from itertools import pairwise
from statistics import median
from types import MappingProxyType
from typing import Final, Protocol
from uuid import UUID

from packages.events.canonical import CanonicalEvent, EventCategory, NetworkProtocol
from packages.features.catalog import FIVE_MINUTES, ONE_MINUTE
from packages.features.classify import is_connection
from packages.features.entity import EntityScope, entities, entity_address, orient
from packages.features.observation import ObservationPoint, event_time
from packages.features.spec import DefaultBehavior, FeatureSpec, FeatureType

type IpAddress = IPv4Address | IPv6Address
type Service = tuple[NetworkProtocol, int]
type FlowKey = tuple[bool, IpAddress, NetworkProtocol, int | None, int | None]
type BeaconPair = tuple[IpAddress, NetworkProtocol, int]

FEATURE_SET_V5: Final = "5.0"
ONE_HOUR: Final = timedelta(hours=1)
SIX_HOURS: Final = timedelta(hours=6)
COUNT_WINDOWS: Final = (ONE_MINUTE, FIVE_MINUTES, ONE_HOUR)
"""The windows every feature but beaconing aggregates over; one hour is the longest."""
BEACON_WINDOW: Final = SIX_HOURS
ACTIVE_WINDOW: Final = FIVE_MINUTES
"""An entity is active at a tick when it has a record in this window (it gets a vector)."""

SMALL_FLOW_BYTES: Final = 200
DNS_PORT: Final = 53
DNS_PROTOCOLS: Final = frozenset({NetworkProtocol.UDP, NetworkProtocol.TCP})
ADMIN_PORTS: Final = frozenset({22, 445, 3389, 5985, 5986})
"""TCP services of remote administration: SSH, SMB, RDP, WinRM."""
RARE_DESTINATION_MAX_ENTITIES: Final = 3
"""A destination fewer entities than this contacted in the profile snapshot is rare."""
BEACON_MIN_FLOWS: Final = 6
BEACON_MAX_FLOWS: Final = 512
BEACON_MAX_PAIRS: Final = 256
NO_PORT: Final = -1
"""The port of a portless pair (ICMP) in beacon pairs and per-port fan-out."""


@dataclass(frozen=True, slots=True)
class FlowRecord:
    """One oriented flow as one of its internal endpoints (the entity) sees it.

    Attributes:
        event_id: The flow event (deduplication key).
        event_time: Position on the feature timeline (:func:`event_time`).
        received_at: When ADIS received the event.
        outbound: The entity initiated the flow.
        reply: A unidirectional reply record: it answers its request and carries the
            answer's bytes, but is no flow of its own.
        unidirectional: The exporter reports each direction as its own record.
        peer: The other endpoint.
        peer_external: The peer lies outside the network's registered ranges.
        protocol: The flow's protocol.
        client_port: The initiator's port (None: portless).
        service_port: The responder's port (None: portless).
        sent: Bytes the entity sent (None: unreported).
        received: Bytes the entity received (None: unreported).
        answer: For a request, bytes back to its initiator (None: unreported or a reply).
    """

    event_id: UUID
    event_time: datetime
    received_at: datetime
    outbound: bool
    reply: bool
    unidirectional: bool
    peer: IpAddress
    peer_external: bool
    protocol: NetworkProtocol
    client_port: int | None
    service_port: int | None
    sent: int | None
    received: int | None
    answer: int | None

    @property
    def key(self) -> FlowKey:
        """What a reply shares with its request."""
        return self.outbound, self.peer, self.protocol, self.client_port, self.service_port

    @property
    def service(self) -> Service | None:
        """``(protocol, responder port)``; None for portless flows."""
        return None if self.service_port is None else (self.protocol, self.service_port)

    @property
    def port_key(self) -> tuple[NetworkProtocol, int]:
        """``(protocol, responder port)``, portless flows under :data:`NO_PORT`."""
        return self.protocol, NO_PORT if self.service_port is None else self.service_port

    @property
    def beacon_candidate(self) -> bool:
        """An outbound request to an external peer: the only records beaconing reads."""
        return self.outbound and not self.reply and self.peer_external

    def failed(self, replies: frozenset[FlowKey] | set[FlowKey]) -> bool:
        """A request known to have gone unanswered (see the module docstring)."""
        if self.unidirectional:
            return self.key not in replies
        return self.answer == 0

    def answered(self, replies: frozenset[FlowKey] | set[FlowKey]) -> bool:
        """A request known to have been answered."""
        if self.unidirectional:
            return self.key in replies
        return self.answer is not None and self.answer > 0


EPOCH: Final = datetime(1970, 1, 1, tzinfo=UTC)
"""Ticks are the multiples of the tick spacing since this instant."""


def tick_ceil(moment: datetime, tick: timedelta) -> datetime:
    """The first tick at or after ``moment``."""
    offset = (moment - EPOCH) % tick
    return moment if not offset else moment - offset + tick


def flow_record(event: CanonicalEvent, entity: str, scope: EntityScope) -> FlowRecord | None:
    """``event`` as the internal entity ``entity`` sees it; None when it is not one of its flows."""
    address = entity_address(entity)
    if not is_connection(event) or address is None or not scope.internal(address):
        return None
    oriented = orient(event)
    flow = oriented.event
    if flow.src_ip == address:
        outbound, peer = True, flow.dst_ip
    elif flow.dst_ip == address:
        outbound, peer = False, flow.src_ip
    else:
        return None
    initiator, responder = flow.bytes_sent, flow.bytes_received
    return FlowRecord(
        event_id=event.event_id,
        event_time=event_time(event),
        received_at=event.received_at,
        outbound=outbound,
        reply=oriented.reply,
        unidirectional=(event.metadata or {}).get("direction_model") == "unidirectional",
        peer=peer,
        peer_external=not scope.internal(peer),
        protocol=flow.protocol,
        client_port=flow.src_port,
        service_port=flow.dst_port,
        sent=initiator if outbound else responder,
        received=responder if outbound else initiator,
        answer=None if oriented.reply else responder,
    )


def flow_records(event: CanonicalEvent, scope: EntityScope) -> tuple[tuple[str, FlowRecord], ...]:
    """``(entity, record)`` for every internal endpoint of a flow, its initiator first."""
    if not is_connection(event):
        return ()
    found: list[tuple[str, FlowRecord]] = []
    for name in entities(orient(event).event, scope):
        record = flow_record(event, name, scope)
        if record is not None:
            found.append((name, record))
    return tuple(found)


# --------------------------------------------------------------------------- profiles


@dataclass(frozen=True, slots=True)
class EntityProfile:
    """What an entity did over the profile days (:mod:`packages.features.profiles`)."""

    peers: frozenset[IpAddress] = frozenset()
    services: frozenset[Service] = frozenset()
    listening: frozenset[Service] = frozenset()
    saturated: bool = False
    """A set hit its cap on some day (or the union its ceiling): novelty is unknown."""


EMPTY_PROFILE: Final = EntityProfile()
"""The profile of an entity the snapshot never saw: everything it does is new."""


class ProfileView(Protocol):
    """A network's profile snapshot, as the window features read it."""

    def ready(self, known_at: datetime) -> bool:
        """Built by ``known_at`` and covering enough days to judge novelty."""
        ...

    def profile(self, entity: str) -> EntityProfile:
        """The entity's profile (:data:`EMPTY_PROFILE` if never seen)."""
        ...

    def popularity(self, destination: IpAddress) -> int:
        """How many of the network's entities contacted ``destination`` in the snapshot."""
        ...


# --------------------------------------------------------------------------- catalog

_NETWORK: Final = (EventCategory.NETWORK,)
_REQUESTS: Final = "requests (flows, not unidirectional reply records)"


def _spec(
    name: str,
    feature_type: FeatureType,
    window: timedelta,
    unit: str,
    description: str,
    *,
    maximum: int | None = None,
) -> FeatureSpec:
    return FeatureSpec(
        name=name,
        type=feature_type,
        description=description,
        aggregation_window=window,
        default_behavior=DefaultBehavior.ZERO_WHEN_EMPTY,
        default_value=feature_type.value_type(0),
        unit=unit,
        source_categories=_NETWORK,
        maximum=maximum,
    )


def _fixed(name: str, feature_type: FeatureType, maximum: int, unit: str, text: str) -> FeatureSpec:
    return FeatureSpec(
        name=name,
        type=feature_type,
        description=text,
        aggregation_window=None,
        default_behavior=DefaultBehavior.ALWAYS_DEFINED,
        default_value=None,
        unit=unit,
        source_categories=(),
        maximum=maximum,
    )


_LABELS: Final = {
    ONE_MINUTE: ("1m", "minute"),
    FIVE_MINUTES: ("5m", "5 minutes"),
    ONE_HOUR: ("1h", "hour"),
}


def _per_window() -> list[FeatureSpec]:
    specs: list[FeatureSpec] = []
    for window in COUNT_WINDOWS:
        suffix, span = _LABELS[window]
        specs += [
            _spec(
                f"out_flows_{suffix}",
                FeatureType.COUNT,
                window,
                "flows",
                f"Outbound {_REQUESTS} of the entity in the last {span}.",
            ),
            _spec(
                f"out_peers_{suffix}",
                FeatureType.DISTINCT_COUNT,
                window,
                "addresses",
                f"Distinct peers of the entity's outbound requests in the last {span}.",
            ),
            _spec(
                f"out_ports_{suffix}",
                FeatureType.DISTINCT_COUNT,
                window,
                "services",
                f"Distinct (protocol, port) of the entity's outbound requests in the last {span}; "
                "portless requests are skipped.",
            ),
            _spec(
                f"out_bytes_{suffix}",
                FeatureType.SUM,
                window,
                "bytes",
                f"Bytes the entity sent on flows it initiated in the last {span} (requests and "
                "their reply records; unreported counters skipped).",
            ),
            _spec(
                f"out_failed_{suffix}",
                FeatureType.COUNT,
                window,
                "flows",
                f"Outbound requests of the last {span} known to have failed (module docstring).",
            ),
        ]
    return specs


def _inbound() -> list[FeatureSpec]:
    specs: list[FeatureSpec] = []
    for window in COUNT_WINDOWS:
        suffix, span = _LABELS[window]
        specs += [
            _spec(
                f"in_flows_{suffix}",
                FeatureType.COUNT,
                window,
                "flows",
                f"Inbound {_REQUESTS} to the entity in the last {span}.",
            ),
            _spec(
                f"in_sources_{suffix}",
                FeatureType.DISTINCT_COUNT,
                window,
                "addresses",
                f"Distinct peers that initiated flows to the entity in the last {span}.",
            ),
            _spec(
                f"in_ports_{suffix}",
                FeatureType.DISTINCT_COUNT,
                window,
                "services",
                f"Distinct (protocol, port) of the entity contacted in the last {span}; "
                "portless requests are skipped.",
            ),
        ]
    return specs


FEATURE_CATALOG_V5: Final[tuple[FeatureSpec, ...]] = (
    *_per_window(),
    _spec(
        "out_max_ports_per_peer_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        "services",
        "Largest number of distinct (protocol, port) the entity requested from one peer in the "
        "last 5 minutes (a vertical scan).",
    ),
    _spec(
        "out_max_ports_per_peer_1h",
        FeatureType.DISTINCT_COUNT,
        ONE_HOUR,
        "services",
        "Largest number of distinct (protocol, port) the entity requested from one peer in the "
        "last hour (a slow vertical scan).",
    ),
    _spec(
        "out_max_peers_per_port_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        "addresses",
        "Largest number of distinct peers the entity requested one (protocol, port) from in the "
        "last 5 minutes, portless requests under port -1 (a horizontal sweep).",
    ),
    _spec(
        "out_max_peers_per_port_1h",
        FeatureType.DISTINCT_COUNT,
        ONE_HOUR,
        "addresses",
        "Largest number of distinct peers the entity requested one (protocol, port) from in the "
        "last hour, portless requests under port -1 (a slow sweep).",
    ),
    _spec(
        "out_small_flows_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        "flows",
        f"Outbound requests of the last 5 minutes whose reported bytes (both directions) total "
        f"less than {SMALL_FLOW_BYTES}.",
    ),
    _spec(
        "out_failed_ratio_5m",
        FeatureType.RATIO,
        FIVE_MINUTES,
        "share of requests",
        "out_failed_5m divided by out_flows_5m; 0 without requests.",
        maximum=1,
    ),
    _spec(
        "out_external_flows_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        "flows",
        "Outbound requests of the last 5 minutes to peers outside the network's ranges.",
    ),
    _spec(
        "out_external_peers_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        "addresses",
        "Distinct external peers of the entity's outbound requests in the last 5 minutes.",
    ),
    _spec(
        "out_external_bytes_5m",
        FeatureType.SUM,
        FIVE_MINUTES,
        "bytes",
        "Bytes the entity sent to external peers in the last 5 minutes, on flows of either "
        "direction.",
    ),
    _spec(
        "out_external_bytes_1h",
        FeatureType.SUM,
        ONE_HOUR,
        "bytes",
        "Bytes the entity sent to external peers in the last hour, on flows of either direction.",
    ),
    _spec(
        "upload_ratio_1h",
        FeatureType.RATIO,
        ONE_HOUR,
        "share of bytes",
        "Bytes the entity sent to external peers divided by all bytes it exchanged with them in "
        "the last hour; 0 without any.",
        maximum=1,
    ),
    *_inbound(),
    _spec(
        "in_external_sources_5m",
        FeatureType.DISTINCT_COUNT,
        FIVE_MINUTES,
        "addresses",
        "Distinct external peers that initiated flows to the entity in the last 5 minutes.",
    ),
    _spec(
        "in_failed_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        "flows",
        "Inbound requests of the last 5 minutes known to have gone unanswered.",
    ),
    _spec(
        "in_bytes_5m",
        FeatureType.SUM,
        FIVE_MINUTES,
        "bytes",
        "Bytes the entity received on flows peers initiated in the last 5 minutes.",
    ),
    _spec(
        "dns_flows_5m",
        FeatureType.COUNT,
        FIVE_MINUTES,
        "flows",
        f"Outbound requests to port {DNS_PORT} (UDP or TCP) in the last 5 minutes.",
    ),
    _spec(
        "dns_servers_1h",
        FeatureType.DISTINCT_COUNT,
        ONE_HOUR,
        "addresses",
        f"Distinct peers of the entity's outbound port-{DNS_PORT} requests in the last hour.",
    ),
    _spec(
        "dns_bytes_out_1h",
        FeatureType.SUM,
        ONE_HOUR,
        "bytes",
        f"Bytes the entity sent on its outbound port-{DNS_PORT} flows in the last hour.",
    ),
    _spec(
        "out_admin_peers_1h",
        FeatureType.DISTINCT_COUNT,
        ONE_HOUR,
        "addresses",
        "Distinct internal peers of the entity's outbound TCP requests to remote administration "
        f"ports {sorted(ADMIN_PORTS)} in the last hour (lateral movement).",
    ),
    _spec(
        "new_peers_1h",
        FeatureType.DISTINCT_COUNT,
        ONE_HOUR,
        "addresses",
        "Distinct peers of the last hour's outbound requests absent from the entity's profile; "
        "0 unless profile_complete.",
    ),
    _spec(
        "new_external_peers_1h",
        FeatureType.DISTINCT_COUNT,
        ONE_HOUR,
        "addresses",
        "The external ones among new_peers_1h; 0 unless profile_complete.",
    ),
    _spec(
        "new_services_1h",
        FeatureType.DISTINCT_COUNT,
        ONE_HOUR,
        "services",
        "Distinct (protocol, port) of the last hour's outbound requests absent from the "
        "entity's profile; 0 unless profile_complete.",
    ),
    _spec(
        "new_listening_ports_1h",
        FeatureType.DISTINCT_COUNT,
        ONE_HOUR,
        "services",
        "Distinct (protocol, port) of the last hour's answered inbound requests absent from the "
        "entity's profile (a newly exposed service); 0 unless profile_complete.",
    ),
    _spec(
        "rare_destination_flows_1h",
        FeatureType.COUNT,
        ONE_HOUR,
        "flows",
        "Outbound requests of the last hour to external peers fewer than "
        f"{RARE_DESTINATION_MAX_ENTITIES} entities of the network contacted in the snapshot; "
        "0 unless profile_complete.",
    ),
    _spec(
        "rare_destination_peers_1h",
        FeatureType.DISTINCT_COUNT,
        ONE_HOUR,
        "addresses",
        "Distinct peers of rare_destination_flows_1h; 0 unless profile_complete.",
    ),
    _spec(
        "beacon_score_6h",
        FeatureType.RATIO,
        SIX_HOURS,
        "score",
        "Highest beaconing score of the entity's pairs in the last 6 hours (module docstring).",
        maximum=1,
    ),
    _spec(
        "beacon_candidates_6h",
        FeatureType.COUNT,
        SIX_HOURS,
        "pairs",
        f"Pairs with {BEACON_MIN_FLOWS} to {BEACON_MAX_FLOWS} requests in the last 6 hours; 0 "
        f"with more than {BEACON_MAX_PAIRS} pairs.",
    ),
    _spec(
        "beacon_pairs_6h",
        FeatureType.DISTINCT_COUNT,
        SIX_HOURS,
        "pairs",
        "Distinct (peer, protocol, port) of the entity's outbound requests to external, not "
        "popular peers in the last 6 hours.",
    ),
    _fixed(
        "hour_of_day", FeatureType.CYCLIC, 23, "hour (UTC)", "Hour of the tick in UTC, 0 to 23."
    ),
    _fixed(
        "day_of_week",
        FeatureType.CYCLIC,
        6,
        "day (Monday=0, UTC)",
        "Day of the week of the tick in UTC, Monday=0 to Sunday=6.",
    ),
    _fixed(
        "window_state_complete",
        FeatureType.FLAG,
        1,
        "flag",
        "1 when every record the windows may contain was held; 0 after an overflow (the counts "
        "are lower bounds and never feed models).",
    ),
    _fixed(
        "profile_complete",
        FeatureType.FLAG,
        1,
        "flag",
        "1 when a ready profile snapshot judged novelty for this entity (not saturated).",
    ),
)
"""Every feature of set 5.0, in vector order."""

FEATURE_NAMES_V5: Final[tuple[str, ...]] = tuple(spec.name for spec in FEATURE_CATALOG_V5)
FEATURES_BY_NAME_V5: Final[Mapping[str, FeatureSpec]] = MappingProxyType(
    {spec.name: spec for spec in FEATURE_CATALOG_V5}
)


# --------------------------------------------------------------------------- aggregation


def _tally[T](counter: Counter[T], value: T, sign: int) -> None:
    remaining = counter[value] + sign
    if remaining:
        counter[value] = remaining
    else:
        del counter[value]


def _tally_by[K, T](groups: dict[K, Counter[T]], key: K, value: T, sign: int) -> None:
    group = groups.setdefault(key, Counter())
    _tally(group, value, sign)
    if not group:
        del groups[key]


def _is_dns(record: FlowRecord) -> bool:
    return record.outbound and record.service_port == DNS_PORT and record.protocol in DNS_PROTOCOLS


def _key_service(key: FlowKey) -> Service | None:
    return None if key[4] is None else (key[2], key[4])


class WindowAggregate:
    """Every aggregate of one window; records can be added and removed in any order.

    Distinct counts are exact multisets. Whether a unidirectional request is answered
    depends on the replies in the same window, so each reply key's count is kept and a
    request's failure (and an inbound request's listening service) follows it.
    """

    __slots__ = (
        "admin_peers",
        "dns_flows",
        "dns_sent",
        "dns_servers",
        "external_flows",
        "external_peers",
        "external_received",
        "external_requests",
        "external_sent",
        "in_external_sources",
        "in_failed_bidirectional",
        "in_flows",
        "in_ports",
        "in_received",
        "in_sources",
        "in_unanswered",
        "listening",
        "out_failed_bidirectional",
        "out_flows",
        "out_peers",
        "out_ports",
        "out_sent",
        "out_small",
        "out_unanswered",
        "peers_by_port",
        "ports_by_peer",
        "replies",
        "unidirectional",
    )

    def __init__(self) -> None:
        self.out_flows = 0
        self.out_failed_bidirectional = 0
        self.out_unanswered = 0
        self.out_small = 0
        self.out_sent = 0
        self.out_peers: Counter[IpAddress] = Counter()
        self.out_ports: Counter[Service] = Counter()
        self.ports_by_peer: dict[IpAddress, Counter[Service]] = {}
        self.peers_by_port: dict[tuple[NetworkProtocol, int], Counter[IpAddress]] = {}
        self.external_flows = 0
        self.external_peers: Counter[IpAddress] = Counter()
        self.external_requests: Counter[IpAddress] = Counter()
        self.external_sent = 0
        self.external_received = 0
        self.in_flows = 0
        self.in_failed_bidirectional = 0
        self.in_unanswered = 0
        self.in_received = 0
        self.in_sources: Counter[IpAddress] = Counter()
        self.in_ports: Counter[Service] = Counter()
        self.in_external_sources: Counter[IpAddress] = Counter()
        self.listening: Counter[Service] = Counter()
        self.dns_flows = 0
        self.dns_servers: Counter[IpAddress] = Counter()
        self.dns_sent = 0
        self.admin_peers: Counter[IpAddress] = Counter()
        self.replies: Counter[FlowKey] = Counter()
        self.unidirectional: Counter[FlowKey] = Counter()

    @property
    def out_failed(self) -> int:
        """Outbound requests known to have failed."""
        return self.out_failed_bidirectional + self.out_unanswered

    @property
    def in_failed(self) -> int:
        """Inbound requests known to have gone unanswered."""
        return self.in_failed_bidirectional + self.in_unanswered

    def add(self, record: FlowRecord) -> None:
        """Count a record entering the window."""
        self._apply(record, 1)

    def remove(self, record: FlowRecord) -> None:
        """Uncount a record leaving the window (it must have been added)."""
        self._apply(record, -1)

    def _apply(self, record: FlowRecord, sign: int) -> None:
        sent = record.sent or 0
        if record.peer_external:
            self.external_sent += sign * sent
            self.external_received += sign * (record.received or 0)
        if record.outbound:
            self.out_sent += sign * sent
            if _is_dns(record):
                self.dns_sent += sign * sent
        else:
            self.in_received += sign * (record.received or 0)
        if record.reply:
            self._reply(record.key, sign)
        elif record.outbound:
            self._outbound(record, sign)
        else:
            self._inbound(record, sign)

    def _reply(self, key: FlowKey, sign: int) -> None:
        before = self.replies[key]
        _tally(self.replies, key, sign)
        after = self.replies[key]
        pending = self.unidirectional[key]
        if (before == 0) == (after == 0) or not pending:
            return
        change = -pending if after else pending  # unanswered requests of the key
        if key[0]:
            self.out_unanswered += change
            return
        self.in_unanswered += change
        service = _key_service(key)
        if service is not None:
            _tally(self.listening, service, -change)

    def _answer(self, record: FlowRecord, sign: int) -> bool | None:
        """Count the request's answer state; whether it is answered (None: unknown)."""
        if record.unidirectional:
            _tally(self.unidirectional, record.key, sign)
            answered = self.replies[record.key] > 0
            if not answered:
                if record.outbound:
                    self.out_unanswered += sign
                else:
                    self.in_unanswered += sign
            return answered
        if record.answer == 0:
            if record.outbound:
                self.out_failed_bidirectional += sign
            else:
                self.in_failed_bidirectional += sign
            return False
        return None if record.answer is None else True

    def _outbound(self, record: FlowRecord, sign: int) -> None:
        self.out_flows += sign
        self._answer(record, sign)
        if (record.sent or 0) + (record.answer or 0) < SMALL_FLOW_BYTES:
            self.out_small += sign
        _tally(self.out_peers, record.peer, sign)
        _tally_by(self.peers_by_port, record.port_key, record.peer, sign)
        service = record.service
        if service is not None:
            _tally(self.out_ports, service, sign)
            _tally_by(self.ports_by_peer, record.peer, service, sign)
        if record.peer_external:
            self.external_flows += sign
            _tally(self.external_peers, record.peer, sign)
            _tally(self.external_requests, record.peer, sign)
        elif record.protocol is NetworkProtocol.TCP and record.service_port in ADMIN_PORTS:
            _tally(self.admin_peers, record.peer, sign)
        if _is_dns(record):
            self.dns_flows += sign
            _tally(self.dns_servers, record.peer, sign)

    def _inbound(self, record: FlowRecord, sign: int) -> None:
        self.in_flows += sign
        answered = self._answer(record, sign)
        _tally(self.in_sources, record.peer, sign)
        if record.peer_external:
            _tally(self.in_external_sources, record.peer, sign)
        service = record.service
        if service is not None:
            _tally(self.in_ports, service, sign)
            if answered:
                _tally(self.listening, service, sign)


def aggregate(records: Iterable[FlowRecord]) -> WindowAggregate:
    """The aggregates of one window's records (each event once, already filtered)."""
    window = WindowAggregate()
    for record in records:
        window.add(record)
    return window


def _ratio(part: int, whole: int) -> float:
    return part / whole if whole else 0.0


def _mad(values: Sequence[float]) -> tuple[float, float]:
    center = median(values)
    return center, median(abs(value - center) for value in values)


def beacon_score(starts: Sequence[tuple[datetime, int]]) -> float:
    """The beaconing score of one pair's requests, ``(event_time, bytes sent)`` in time order."""
    first = starts[0][0]
    times = [(moment - first).total_seconds() for moment, _ in starts]
    gaps = [later - earlier for earlier, later in pairwise(times)]
    gap_median, gap_mad = _mad(gaps)
    regularity = 0.0 if gap_median <= 0 else 1.0 - min(1.0, gap_mad / gap_median)
    size_median, size_mad = _mad([float(size) for _, size in starts])
    stability = 1.0 - min(1.0, size_mad / max(size_median, 1.0))
    coverage = min(1.0, times[-1] / BEACON_WINDOW.total_seconds())
    return regularity * (0.5 + 0.5 * stability) * coverage


class BeaconPairs:
    """The beaconing records of a window, grouped by pair; each pair's score is cached."""

    __slots__ = ("_pairs", "_scores")

    def __init__(self) -> None:
        self._pairs: dict[BeaconPair, list[tuple[datetime, UUID, int]]] = {}
        self._scores: dict[BeaconPair, float] = {}

    @staticmethod
    def _entry(record: FlowRecord) -> tuple[BeaconPair, tuple[datetime, UUID, int]]:
        pair: BeaconPair = (record.peer, *record.port_key)
        return pair, (record.event_time, record.event_id, record.sent or 0)

    def add(self, record: FlowRecord) -> None:
        """Hold a beaconing record entering the window (others are ignored)."""
        if record.beacon_candidate:
            pair, entry = self._entry(record)
            insort(self._pairs.setdefault(pair, []), entry)
            self._scores.pop(pair, None)

    def remove(self, record: FlowRecord) -> None:
        """Drop a beaconing record leaving the window (it must have been added)."""
        if record.beacon_candidate:
            pair, entry = self._entry(record)
            starts = self._pairs[pair]
            del starts[bisect_left(starts, entry)]
            if not starts:
                del self._pairs[pair]
            self._scores.pop(pair, None)

    def summary(self, eligible: Callable[[IpAddress], bool]) -> tuple[float, int, int]:
        """``(beacon_score_6h, beacon_candidates_6h, beacon_pairs_6h)`` over eligible pairs."""
        pairs = [pair for pair in self._pairs if eligible(pair[0])]
        if len(pairs) > BEACON_MAX_PAIRS:
            return 0.0, 0, len(pairs)
        best, candidates = 0.0, 0
        for pair in pairs:
            starts = self._pairs[pair]
            if not BEACON_MIN_FLOWS <= len(starts) <= BEACON_MAX_FLOWS:
                continue
            candidates += 1
            score = self._scores.get(pair)
            if score is None:
                score = self._scores[pair] = beacon_score([(at, size) for at, _, size in starts])
            best = max(best, score)
        return best, candidates, len(pairs)


def beacon_pairs(records: Iterable[FlowRecord]) -> BeaconPairs:
    """The beaconing pairs of a window's records."""
    pairs = BeaconPairs()
    for record in records:
        pairs.add(record)
    return pairs


def beacon(
    records: Iterable[FlowRecord], eligible: Callable[[IpAddress], bool]
) -> tuple[float, int, int]:
    """``(beacon_score_6h, beacon_candidates_6h, beacon_pairs_6h)`` of the window's records."""
    return beacon_pairs(records).summary(eligible)


def window_features(
    windows: Mapping[timedelta, WindowAggregate],
    beacons: "BeaconPairs",
    at: ObservationPoint,
    snapshot: ProfileView | None,
    *,
    complete: bool,
) -> dict[str, int | float]:
    """Every feature of set 5.0 from the windows' aggregates (shared by every path)."""
    ready = snapshot is not None and snapshot.ready(at.known_at)
    profile = snapshot.profile(at.host_id) if snapshot is not None and ready else EMPTY_PROFILE
    profiled = ready and not profile.saturated
    values: dict[str, int | float] = {}
    for length in COUNT_WINDOWS:
        suffix, window = _LABELS[length][0], windows[length]
        values |= {
            f"out_flows_{suffix}": window.out_flows,
            f"out_peers_{suffix}": len(window.out_peers),
            f"out_ports_{suffix}": len(window.out_ports),
            f"out_bytes_{suffix}": window.out_sent,
            f"out_failed_{suffix}": window.out_failed,
        }
    five, hour = windows[FIVE_MINUTES], windows[ONE_HOUR]
    values |= {
        "out_max_ports_per_peer_5m": max(map(len, five.ports_by_peer.values()), default=0),
        "out_max_ports_per_peer_1h": max(map(len, hour.ports_by_peer.values()), default=0),
        "out_max_peers_per_port_5m": max(map(len, five.peers_by_port.values()), default=0),
        "out_max_peers_per_port_1h": max(map(len, hour.peers_by_port.values()), default=0),
        "out_small_flows_5m": five.out_small,
        "out_failed_ratio_5m": _ratio(five.out_failed, five.out_flows),
        "out_external_flows_5m": five.external_flows,
        "out_external_peers_5m": len(five.external_peers),
        "out_external_bytes_5m": five.external_sent,
        "out_external_bytes_1h": hour.external_sent,
        "upload_ratio_1h": _ratio(hour.external_sent, hour.external_sent + hour.external_received),
    }
    for length in COUNT_WINDOWS:
        suffix, window = _LABELS[length][0], windows[length]
        values |= {
            f"in_flows_{suffix}": window.in_flows,
            f"in_sources_{suffix}": len(window.in_sources),
            f"in_ports_{suffix}": len(window.in_ports),
        }
    values |= {
        "in_external_sources_5m": len(five.in_external_sources),
        "in_failed_5m": five.in_failed,
        "in_bytes_5m": five.in_received,
        "dns_flows_5m": five.dns_flows,
        "dns_servers_1h": len(hour.dns_servers),
        "dns_bytes_out_1h": hour.dns_sent,
        "out_admin_peers_1h": len(hour.admin_peers),
    }
    values |= _novelty(hour, profile, snapshot if profiled else None)

    def eligible(peer: IpAddress) -> bool:
        return (
            not ready
            or snapshot is None
            or snapshot.popularity(peer) < (RARE_DESTINATION_MAX_ENTITIES)
        )

    score, candidates, pairs = beacons.summary(eligible)
    values |= {
        "beacon_score_6h": score,
        "beacon_candidates_6h": candidates,
        "beacon_pairs_6h": pairs,
        "hour_of_day": at.as_of.hour,
        "day_of_week": at.as_of.weekday(),
        "window_state_complete": int(complete),
        "profile_complete": int(profiled),
    }
    return {name: values[name] for name in FEATURE_NAMES_V5}


def _novelty(
    hour: WindowAggregate, profile: EntityProfile, snapshot: ProfileView | None
) -> dict[str, int | float]:
    if snapshot is None:
        return dict.fromkeys(
            (
                "new_peers_1h",
                "new_external_peers_1h",
                "new_services_1h",
                "new_listening_ports_1h",
                "rare_destination_flows_1h",
                "rare_destination_peers_1h",
            ),
            0,
        )
    new_peers = hour.out_peers.keys() - profile.peers
    rare = {
        peer: count
        for peer, count in hour.external_requests.items()
        if snapshot.popularity(peer) < RARE_DESTINATION_MAX_ENTITIES
    }
    return {
        "new_peers_1h": len(new_peers),
        "new_external_peers_1h": len(new_peers & hour.external_peers.keys()),
        "new_services_1h": len(hour.out_ports.keys() - profile.services),
        "new_listening_ports_1h": len(hour.listening.keys() - profile.listening),
        "rare_destination_flows_1h": sum(rare.values()),
        "rare_destination_peers_1h": len(rare),
    }


def visible(
    records: Iterable[FlowRecord], at: ObservationPoint, window: timedelta
) -> list[FlowRecord]:
    """Records known at ``at`` in ``(as_of - window, as_of]``, each event once."""
    seen: set[UUID] = set()
    start = at.as_of - window
    found: list[FlowRecord] = []
    for record in records:
        if (
            record.event_id in seen
            or record.received_at > at.known_at
            or not start < record.event_time <= at.as_of
        ):
            continue
        seen.add(record.event_id)
        found.append(record)
    return found


def extract_entity_window(
    records: Iterable[FlowRecord],
    at: ObservationPoint,
    snapshot: ProfileView | None = None,
) -> dict[str, int | float]:
    """Feature set 5.0 of ``at.host_id`` (an entity) at ``at``, from its records: the reference.

    ``records`` may hold anything of the entity: records outside the windows, received
    after ``known_at`` or repeated are ignored.
    """
    pool = visible(records, at, BEACON_WINDOW)
    windows = {length: aggregate(visible(pool, at, length)) for length in COUNT_WINDOWS}
    return window_features(windows, beacon_pairs(pool), at, snapshot, complete=True)


def is_active(records: Iterable[FlowRecord], at: ObservationPoint) -> bool:
    """Whether the entity gets a vector at ``at``: a known record in the active window."""
    return bool(visible(records, at, ACTIVE_WINDOW))


def anchor(records: Iterable[FlowRecord], at: ObservationPoint) -> FlowRecord | None:
    """The entity's latest known record of the active window: the vector's representative event."""
    return max(
        visible(records, at, ACTIVE_WINDOW),
        key=lambda record: (record.event_time, record.received_at, record.event_id),
        default=None,
    )
