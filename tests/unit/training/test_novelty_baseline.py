"""Learning a novelty baseline from a clean period and measuring drift against it."""

import random
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid5

import pytest

from ml.training import novelty_baseline
from packages.features import FEATURE_SET_V3, EventFeatureVector, FeatureVectorV3
from tests.unit.fusion.test_novelty import clean_values

START = datetime(2026, 10, 20, tzinfo=UTC)
NAMESPACE = UUID("8d0f6a43-6d7c-4b67-9b9e-6a3c27a3f0c1")


def stream(rows: int, seed: int, **shift: int) -> list[EventFeatureVector]:
    rng = random.Random(seed)
    vectors = []
    for i in range(rows):
        at = START + timedelta(seconds=30 * i)
        values = clean_values(rng)
        for name, amount in shift.items():
            values[name] = int(values[name]) + amount
        vector = FeatureVectorV3(
            host_id=f"host-{i % 7}",
            as_of=at,
            known_at=at,
            hour_of_day=at.hour,
            day_of_week=at.weekday(),
            **values,  # type: ignore[arg-type]
        )
        vectors.append(EventFeatureVector.from_vector(uuid5(NAMESPACE, f"{seed}-{i}"), vector))
    return vectors


class MemorySource:
    """In-memory feature source with the database source's period filter."""

    def __init__(self, vectors: list[EventFeatureVector]) -> None:
        self.vectors = vectors

    async def load(
        self, *, since: datetime, until: datetime, feature_schema_version: str
    ) -> list[EventFeatureVector]:
        return [
            v
            for v in self.vectors
            if since <= v.window_end < until and v.feature_schema_version == feature_schema_version
        ]


def test_halves_are_disjoint_and_cover_the_period() -> None:
    vectors = stream(400, seed=1)
    reference, calibration = novelty_baseline.split_halves(vectors)
    assert {v.id for v in reference}.isdisjoint({v.id for v in calibration})
    assert len(reference) + len(calibration) == 400
    assert min(len(reference), len(calibration)) > 150


async def test_learn_then_check_clean_and_drifted_traffic() -> None:
    clean = MemorySource(stream(4_000, seed=1))
    until = START + timedelta(days=2)
    baseline = await novelty_baseline.learn(
        clean, since=START, until=until, feature_set_version=FEATURE_SET_V3, created_at=until
    )
    assert baseline.period_start == START
    assert baseline.reference_rows + baseline.calibration_rows == 4_000
    fresh = MemorySource(stream(2_000, seed=2))
    calm = await novelty_baseline.check(fresh, baseline, since=START, until=until)
    assert calm["drift_ratio"] < 3
    busier = MemorySource(stream(2_000, seed=3, unique_destination_ips_1m=40))
    drifted = await novelty_baseline.check(busier, baseline, since=START, until=until)
    assert drifted["drift_ratio"] > 20
    assert next(iter(drifted["fired_by_strongest_feature"])) == "unique_destination_ips_1m"


async def test_a_short_period_is_refused() -> None:
    with pytest.raises(ValueError, match="at least"):
        await novelty_baseline.learn(
            MemorySource(stream(100, seed=1)),
            since=START,
            until=START + timedelta(days=1),
            feature_set_version=FEATURE_SET_V3,
        )
