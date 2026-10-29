"""Behavioral feature functions.

Each function is pure and independent: it takes any iterable of canonical events (other
hosts' events, duplicates and future events included) and an :class:`ObservationPoint`,
reads events only through :func:`window_events`, and never reads the wall clock. Windowed
functions take the window as a parameter; the feature catalog fixes it per feature.

Events are recognized by category and ``event_type``. A type matches its base type or a
dotted subtype: ``authentication.login.ssh`` is a login attempt, ``authentication.logout``
is not.
"""

from collections import Counter
from collections.abc import Iterable, Iterator
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Final, TypeGuard

from packages.events.canonical import (
    AuthenticationEvent,
    CanonicalEvent,
    NetworkFlowEvent,
    NetworkProtocol,
    ProcessEvent,
)
from packages.features.observation import ObservationPoint, window_events

LOGIN_EVENT_TYPE: Final = "authentication.login"
"""Authentication events of this type (or a subtype) are login attempts."""
CONNECTION_EVENT_TYPES: Final = ("network.flow", "network.connection_opened")
"""Network events of these types (or subtypes) are connections; closing events are not."""
PROCESS_SPAWN_EVENT_TYPE: Final = "process.started"
"""Process events of this type (or a subtype) are process spawns."""

_SECONDS_PER_MINUTE: Final = 60.0

INTERNAL_NETWORKS: Final[tuple[IPv4Network | IPv6Network, ...]] = (
    IPv4Network("10.0.0.0/8"),
    IPv4Network("172.16.0.0/12"),
    IPv4Network("192.168.0.0/16"),
    IPv4Network("100.64.0.0/10"),
    IPv4Network("127.0.0.0/8"),
    IPv4Network("169.254.0.0/16"),
    IPv6Network("::1/128"),
    IPv6Network("fe80::/10"),
    IPv6Network("fc00::/7"),
)
"""Internal (private, shared, loopback, link-local) networks of feature set 2.0.

Part of the feature contract, not a setting: every other address is external, the
documentation ranges included (they stand for the internet in tests and simulations).
"""


def is_external(address: IPv4Address | IPv6Address) -> bool:
    """Whether ``address`` lies outside every internal network (feature set 2.0)."""
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return not any(
        address.version == network.version and address in network for network in INTERNAL_NETWORKS
    )


def _has_type(event: CanonicalEvent, *base_types: str) -> bool:
    return any(
        event.event_type == base or event.event_type.startswith(f"{base}.") for base in base_types
    )


def is_login_attempt(event: CanonicalEvent) -> TypeGuard[AuthenticationEvent]:
    """Whether ``event`` is a login attempt (successful or not)."""
    return isinstance(event, AuthenticationEvent) and _has_type(event, LOGIN_EVENT_TYPE)


def is_connection(event: CanonicalEvent) -> TypeGuard[NetworkFlowEvent]:
    """Whether ``event`` is a connection (a flow or an opening, not a closing)."""
    return isinstance(event, NetworkFlowEvent) and _has_type(event, *CONNECTION_EVENT_TYPES)


def is_process_event(event: CanonicalEvent) -> TypeGuard[ProcessEvent]:
    """Whether ``event`` is a process event of any type."""
    return isinstance(event, ProcessEvent)


def is_process_spawn(event: CanonicalEvent) -> TypeGuard[ProcessEvent]:
    """Whether ``event`` is a process start."""
    return isinstance(event, ProcessEvent) and _has_type(event, PROCESS_SPAWN_EVENT_TYPE)


def rate_per_minute(count: int, window: timedelta) -> float:
    """``count`` events over ``window``, as events per minute."""
    return count * _SECONDS_PER_MINUTE / window.total_seconds()


def _login_attempts(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> Iterator[AuthenticationEvent]:
    for event in window_events(events, at, window):
        if is_login_attempt(event):
            yield event


def _connections(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> Iterator[NetworkFlowEvent]:
    for event in window_events(events, at, window):
        if is_connection(event):
            yield event


def _process_events(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> Iterator[ProcessEvent]:
    for event in window_events(events, at, window):
        if is_process_event(event):
            yield event


def failed_logins(events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta) -> int:
    """Count the host's failed login attempts in the window."""
    return sum(1 for event in _login_attempts(events, at, window) if not event.success)


def successful_logins(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count the host's successful login attempts in the window."""
    return sum(1 for event in _login_attempts(events, at, window) if event.success)


def unique_source_ips(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count distinct source addresses of the host's login attempts and connections.

    Login attempts without a ``src_ip`` are skipped.
    """
    pool = tuple(events)
    addresses: set[IPv4Address | IPv6Address] = {
        event.src_ip for event in _login_attempts(pool, at, window) if event.src_ip is not None
    }
    addresses.update(event.src_ip for event in _connections(pool, at, window))
    return len(addresses)


def unique_destination_ports(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count distinct ``(protocol, dst_port)`` pairs of the host's connections.

    Connections without ports (ICMP and other portless protocols) are skipped.
    """
    ports: set[tuple[NetworkProtocol, int]] = {
        (event.protocol, event.dst_port)
        for event in _connections(events, at, window)
        if event.dst_port is not None
    }
    return len(ports)


def connection_count(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count the host's connections in the window."""
    return sum(1 for _ in _connections(events, at, window))


def bytes_sent(events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta) -> int:
    """Sum ``bytes_sent`` (bytes from each flow's source) over the host's connections.

    Connections that do not report the counter are skipped.
    """
    return sum(
        event.bytes_sent
        for event in _connections(events, at, window)
        if event.bytes_sent is not None
    )


def bytes_received(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Sum ``bytes_received`` (bytes to each flow's source) over the host's connections.

    Connections that do not report the counter are skipped.
    """
    return sum(
        event.bytes_received
        for event in _connections(events, at, window)
        if event.bytes_received is not None
    )


def process_spawn_count(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count processes started on the host in the window."""
    return sum(1 for event in window_events(events, at, window) if is_process_spawn(event))


def unique_processes(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count distinct process names (exact, case-sensitive) in the host's process events."""
    return len({event.process_name for event in _process_events(events, at, window)})


def event_rate(events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta) -> float:
    """Return the host's events per minute, of every category, averaged over the window."""
    return rate_per_minute(sum(1 for _ in window_events(events, at, window)), window)


def hour_of_day(at: ObservationPoint) -> int:
    """Return the hour of the observation time in UTC (0-23)."""
    return at.as_of.hour


def day_of_week(at: ObservationPoint) -> int:
    """Return the day of the week of the observation time in UTC (Monday 0 to Sunday 6)."""
    return at.as_of.weekday()


def failed_logins_external(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count failed login attempts whose ``src_ip`` is external (no ``src_ip``: skipped)."""
    return sum(
        1
        for event in _login_attempts(events, at, window)
        if not event.success and event.src_ip is not None and is_external(event.src_ip)
    )


def failed_login_usernames(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count distinct usernames of failed login attempts (no ``username``: skipped)."""
    return len(
        {
            event.username
            for event in _login_attempts(events, at, window)
            if not event.success and event.username is not None
        }
    )


def login_failure_ratio(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> float:
    """Return failed login attempts divided by all login attempts; 0.0 without attempts."""
    outcomes = [event.success for event in _login_attempts(events, at, window)]
    return failure_ratio(sum(1 for success in outcomes if not success), len(outcomes))


def failure_ratio(failed: int, attempts: int) -> float:
    """``failed / attempts``, 0.0 when there were no attempts (shared by both extractors)."""
    return failed / attempts if attempts else 0.0


def external_connection_count(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count connections with an external ``src_ip`` or ``dst_ip``."""
    return sum(
        1
        for event in _connections(events, at, window)
        if is_external(event.src_ip) or is_external(event.dst_ip)
    )


def external_inbound_ports(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count distinct ``(protocol, dst_port)`` of connections from an external ``src_ip``.

    Connections without ports are skipped.
    """
    return len(
        {
            (event.protocol, event.dst_port)
            for event in _connections(events, at, window)
            if event.dst_port is not None and is_external(event.src_ip)
        }
    )


def external_bytes_sent(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Sum ``bytes_sent`` of connections to an external ``dst_ip`` (no counter: skipped)."""
    return sum(
        event.bytes_sent
        for event in _connections(events, at, window)
        if event.bytes_sent is not None and is_external(event.dst_ip)
    )


def unique_destination_ips(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count distinct ``dst_ip`` values of the host's connections."""
    return len({event.dst_ip for event in _connections(events, at, window)})


type ConnectionSignature = tuple[NetworkProtocol, int, int, int]


def size_class(value: int | None) -> int:
    """The bit length of a byte counter (0 for 0 bytes, -1 when unreported)."""
    return -1 if value is None else value.bit_length()


def connection_signature(event: NetworkFlowEvent) -> ConnectionSignature:
    """``(protocol, dst_port, size class of bytes_sent, size class of bytes_received)``.

    ``dst_port`` is -1 for portless protocols; size classes are :func:`size_class`. Part of
    feature set 3.0: identical floods and scans repeat one signature.
    """
    return (
        event.protocol,
        -1 if event.dst_port is None else event.dst_port,
        size_class(event.bytes_sent),
        size_class(event.bytes_received),
    )


def dominant_signature_connections(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> int:
    """Count the host's connections sharing the window's most frequent signature."""
    counts = Counter(connection_signature(event) for event in _connections(events, at, window))
    return max(counts.values(), default=0)
