"""Deterministic synthetic vectors; these are test fixtures, never benchmark data."""

import random
from datetime import UTC, datetime, timedelta
from uuid import NAMESPACE_URL, uuid5

from ml.training.split import SplitPlan
from packages.features import EventFeatureVector, FeatureVector

START = datetime(2026, 1, 1, tzinfo=UTC)
PLAN = SplitPlan(
    since=START,
    train_until=START + timedelta(minutes=90),
    validation_until=START + timedelta(minutes=135),
    test_until=START + timedelta(minutes=180),
)


def sample(index: int, *, attack: bool = False) -> EventFeatureVector:
    """Return one valid canonical feature record at an explicit observation time."""
    rng = random.Random(index)
    at = START + timedelta(minutes=index)
    count = 100_000 if attack else rng.randint(1, 20)
    vector = FeatureVector(
        host_id="test-host",
        as_of=at,
        known_at=at,
        failed_logins_1m=count,
        failed_logins_5m=count * 5,
        successful_logins_5m=rng.randint(1, 10),
        unique_source_ips_5m=count,
        unique_destination_ports_5m=count,
        connection_count_1m=count * 2,
        connection_count_5m=count * 10,
        bytes_sent_5m=count * 1024,
        bytes_received_5m=count * 2048,
        process_spawn_count_5m=count,
        unique_processes_5m=count,
        event_rate=float(count * 4),
        hour_of_day=at.hour,
        day_of_week=at.weekday(),
    )
    return EventFeatureVector.from_vector(uuid5(NAMESPACE_URL, f"adis-step23-test/{index}"), vector)


def dataset() -> list[EventFeatureVector]:
    """Three hours of sample vectors, with enough space for purged evaluation splits."""
    return [sample(i) for i in range(180)]
