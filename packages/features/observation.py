"""Point-in-time observations and the visibility rules that prevent future-data leakage.

A feature is always computed *as of* an :class:`ObservationPoint`. Only events that
existed, and that ADIS already knew about, at that point may contribute:

1. An event sits on the feature timeline at :func:`event_time`: its source ``timestamp``,
   but never later than its ``received_at``. A source claiming a future time is placed at
   the moment ADIS received the event, so a forged future timestamp cannot move an event
   out of the windows it belongs to.
2. It is visible at ``(host_id, as_of, known_at)`` when it concerns that host, its event
   time is at or before ``as_of``, and it was received at or before ``known_at``.
3. It falls in a window ``w`` when it is visible and its event time is in
   ``(as_of - w, as_of]``: the start is exclusive, so adjacent windows never share an event.
4. Each ``event_id`` counts once, because Kafka delivery is at-least-once.

Nothing here reads the wall clock, so replaying stored events reproduces exactly the
values computed online.
"""

from collections.abc import Iterable, Iterator
from datetime import datetime, timedelta
from ipaddress import IPv4Address, IPv6Address
from typing import Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator
from pydantic_core import PydanticCustomError

from packages.events.canonical import CanonicalEvent, NetworkProtocol
from packages.events.canonical.v1 import Identifier, UtcDatetime
from packages.features.classify import (
    ConnectionSignature,
    connection_signature,
    is_connection,
    is_login_attempt,
)


def event_time(event: CanonicalEvent) -> datetime:
    """Return when ``event`` sits on the feature timeline.

    This is its source ``timestamp``, clamped to ``received_at``: an event cannot have
    happened after ADIS received it.
    """
    return min(event.timestamp, event.received_at)


def ensure_observable(as_of: datetime, known_at: datetime) -> None:
    """Reject an observation of a time that ADIS had not reached yet.

    Raises:
        PydanticCustomError: When ``as_of`` is later than ``known_at``.
    """
    if as_of > known_at:
        raise PydanticCustomError("as_of_after_known_at", "as_of must not be later than known_at")


class ObservationSubject(BaseModel):
    """The observed event's own entities, read by the features of set 4.0.

    Classified with the same predicates as the feature functions: a login attempt has a
    source; a connection has a source, a destination address, a signature and, with ports,
    a service.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    source_ip: IPv4Address | IPv6Address | None = None
    destination_ip: IPv4Address | IPv6Address | None = None
    service: tuple[NetworkProtocol, int] | None = None
    signature: ConnectionSignature | None = None

    @classmethod
    def of(cls, event: CanonicalEvent) -> Self:
        """The entities of ``event`` (all None for events that have none)."""
        if is_login_attempt(event):
            return cls(source_ip=event.src_ip)
        if is_connection(event):
            return cls(
                source_ip=event.src_ip,
                destination_ip=event.dst_ip,
                service=None if event.dst_port is None else (event.protocol, event.dst_port),
                signature=connection_signature(event),
            )
        return cls()


class ObservationPoint(BaseModel):
    """The host and the point in time that features are computed for."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    host_id: Identifier = Field(description="Host whose behavior is described.")
    as_of: UtcDatetime = Field(description="Windows end here (inclusive); later events are future.")
    known_at: UtcDatetime = Field(
        description="Only events received at or before this time are known; >= as_of."
    )
    subject: ObservationSubject | None = Field(
        default=None,
        description="The observed event's entities (feature set 4.0); None: no event observed.",
    )

    @model_validator(mode="after")
    def _observable(self) -> Self:
        ensure_observable(self.as_of, self.known_at)
        return self

    @classmethod
    def for_event(cls, event: CanonicalEvent) -> Self:
        """Observe ``event``'s host at the moment the event was received.

        This is what an online detector scoring ``event`` could know: the event itself and
        every earlier event of the host that ADIS had received by then. Computing it again
        later from stored events gives the same observation.

        Raises:
            ValueError: When the event is not attributed to a host.
        """
        if event.host_id is None:
            raise ValueError("the event has no host_id; host features need an attributed host")
        return cls(
            host_id=event.host_id,
            as_of=event_time(event),
            known_at=event.received_at,
            subject=ObservationSubject.of(event),
        )


def is_visible(event: CanonicalEvent, at: ObservationPoint) -> bool:
    """Return whether ``event`` concerns ``at``'s host and was known and past at ``at``."""
    return (
        event.host_id == at.host_id
        and event.received_at <= at.known_at
        and event_time(event) <= at.as_of
    )


def window_events(
    events: Iterable[CanonicalEvent], at: ObservationPoint, window: timedelta
) -> Iterator[CanonicalEvent]:
    """Yield the visible events in ``(at.as_of - window, at.as_of]``, each ``event_id`` once.

    This is the only way feature functions read events, so every feature obeys the same
    leakage rules. Input order does not matter.

    Raises:
        ValueError: When ``window`` is not positive.
    """
    if window <= timedelta(0):
        raise ValueError("the aggregation window must be positive")
    return _events_after(events, at, at.as_of - window)


def _events_after(
    events: Iterable[CanonicalEvent], at: ObservationPoint, start: datetime
) -> Iterator[CanonicalEvent]:
    seen: set[UUID] = set()
    for event in events:
        if not is_visible(event, at) or event_time(event) <= start or event.event_id in seen:
            continue
        seen.add(event.event_id)
        yield event
