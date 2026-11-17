"""What an event is, for the feature contract: login attempt, connection, process, signature.

Kept free of any dependency on observations and windows, so both the feature functions
and :class:`~packages.features.observation.ObservationPoint` (which records the scored
event's own entities, feature set 4.0) classify events with the same predicates.
:mod:`packages.features.functions` re-exports every name.
"""

from typing import Final, TypeGuard

from packages.events.canonical import (
    AuthenticationEvent,
    CanonicalEvent,
    NetworkFlowEvent,
    NetworkProtocol,
    ProcessEvent,
)

LOGIN_EVENT_TYPE: Final = "authentication.login"
"""Authentication events of this type (or a subtype) are login attempts."""
CONNECTION_EVENT_TYPES: Final = ("network.flow", "network.connection_opened")
"""Network events of these types (or subtypes) are connections; closing events are not."""
PROCESS_SPAWN_EVENT_TYPE: Final = "process.started"
"""Process events of this type (or a subtype) are process spawns."""

type ConnectionSignature = tuple[NetworkProtocol, int, int, int]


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
