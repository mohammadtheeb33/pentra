"""Canonical events placed on an explicit timeline around one observation point."""

from datetime import UTC, datetime, timedelta

from packages.events.canonical import (
    AuthenticationEvent,
    NetworkFlowEvent,
    ProcessEvent,
    SystemEvent,
)
from packages.features import ObservationPoint
from tests.unit.events.canonical import samples

AS_OF = datetime(2026, 9, 26, 12, 0, tzinfo=UTC)  # a Saturday
HOST = "web-1"
OTHER_HOST = "db-1"


def point(
    *, as_of: datetime = AS_OF, known_at: datetime | None = None, host: str = HOST
) -> ObservationPoint:
    """Observe ``host`` as of ``as_of``, knowing what was received by ``known_at`` (or as_of)."""
    return ObservationPoint(
        host_id=host, as_of=as_of, known_at=as_of if known_at is None else known_at
    )


def _placed(ago: timedelta, latency: timedelta, host: str | None) -> dict[str, object]:
    """Event time ``ago`` before AS_OF, received ``latency`` after that."""
    timestamp = AS_OF - ago
    return {
        "timestamp": timestamp.isoformat(),
        "received_at": (timestamp + latency).isoformat(),
        "host_id": host,
    }


def login(
    *,
    ago: timedelta = timedelta(seconds=10),
    latency: timedelta = timedelta(0),
    host: str | None = HOST,
    success: bool = False,
    **overrides: object,
) -> AuthenticationEvent:
    """A login attempt, failed unless ``success``."""
    return AuthenticationEvent.model_validate(
        samples.authentication(
            **_placed(ago, latency, host),
            success=success,
            failure_reason=None if success else "invalid_credentials",
            **overrides,
        )
    )


def flow(
    *,
    ago: timedelta = timedelta(seconds=10),
    latency: timedelta = timedelta(0),
    host: str | None = HOST,
    **overrides: object,
) -> NetworkFlowEvent:
    """A TCP flow to port 443."""
    return NetworkFlowEvent.model_validate(
        samples.network(**_placed(ago, latency, host), **overrides)
    )


def icmp_flow(
    *,
    ago: timedelta = timedelta(seconds=10),
    latency: timedelta = timedelta(0),
    host: str | None = HOST,
    **overrides: object,
) -> NetworkFlowEvent:
    """A portless ICMP flow."""
    return NetworkFlowEvent.model_validate(
        samples.network(
            **_placed(ago, latency, host),
            protocol="icmp",
            src_port=None,
            dst_port=None,
            **overrides,
        )
    )


def process(
    *,
    ago: timedelta = timedelta(seconds=10),
    latency: timedelta = timedelta(0),
    host: str | None = HOST,
    **overrides: object,
) -> ProcessEvent:
    """A process start (``sshd`` unless overridden)."""
    return ProcessEvent.model_validate(samples.process(**_placed(ago, latency, host), **overrides))


def system(
    *,
    ago: timedelta = timedelta(seconds=10),
    latency: timedelta = timedelta(0),
    host: str | None = HOST,
    **overrides: object,
) -> SystemEvent:
    """A service-stopped system event."""
    return SystemEvent.model_validate(samples.system(**_placed(ago, latency, host), **overrides))
