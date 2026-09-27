"""Behavioral feature functions.

Each function is pure and independent: it takes any iterable of canonical events (other
hosts' events, duplicates and future events included) and an :class:`ObservationPoint`,
reads events only through :func:`window_events`, and never reads the wall clock. Windowed
functions take the window as a parameter; the feature catalog fixes it per feature.

Events are recognized by category and ``event_type``. A type matches its base type or a
dotted subtype: ``authentication.login.ssh`` is a login attempt, ``authentication.logout``
is not.
"""

from collections.abc import Iterable, Iterator
from datetime import timedelta
from ipaddress import IPv4Address, IPv6Address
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
