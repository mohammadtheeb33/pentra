"""Explicit canonical observations for statistical tests, never production benchmarks."""

from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from packages.features import EventFeatureVector, FeatureVector
from tests.unit.detection.samples import sample

NOW = datetime(2026, 9, 27, 12, tzinfo=UTC)


def point(
    minutes: float = 0,
    *,
    host: str = "test-host",
    value: int = 2,
    known_at: datetime | None = None,
    **changes: object,
) -> FeatureVector:
    """Place a complete valid vector relative to a fixed current observation."""
    at = NOW + timedelta(minutes=minutes)
    return FeatureVector.model_validate(
        {
            **sample(0).to_vector().model_dump(),
            "host_id": host,
            "as_of": at,
            "known_at": known_at or at,
            "failed_logins_1m": value,
            "failed_logins_5m": value,
            "hour_of_day": at.hour,
            "day_of_week": at.weekday(),
            **changes,
        }
    )


def history(count: int = 25, *, host: str = "test-host", value: int = 2) -> list[FeatureVector]:
    """Five-minute-spaced non-overlapping historical observations."""
    return [point(-5 * i, host=host, value=value) for i in range(count, 0, -1)]


def record(vector: FeatureVector) -> EventFeatureVector:
    """Wrap a canonical observation with a deterministic source-event identity."""
    return EventFeatureVector.from_vector(
        uuid5(
            NAMESPACE_URL,
            f"adis-statistical-test/{vector.host_id}/{vector.as_of}/{vector.known_at}",
        ),
        vector,
    )
