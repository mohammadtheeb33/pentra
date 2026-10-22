"""ADIS-LAB-v1 builder: on-time replay, labels attached after extraction, purged splits."""

from datetime import UTC, datetime, timedelta
from typing import Final

import pytest

from ml.datasets.benchmarks import lab
from ml.datasets.benchmarks.common import DatasetError
from ml.datasets.lab_scenarios import LabScenarioConfig, generate
from ml.training.split import SplitPlan, split_vectors
from packages.features import ObservationPoint, extract_feature_vector

SMALL: Final = LabScenarioConfig(
    run_id="p7-lab-test",
    start=datetime(2026, 1, 5, tzinfo=UTC),  # a Monday
    duration_minutes=10 * 24 * 60,
    hosts=2,
    benign_interval_seconds=900.0,
    attacks=12,
    seed=11,
)
CUTOFFS: Final = (7, 8, 9, 10)


@pytest.fixture(scope="module")
def built() -> lab.LabDataset:
    return lab.build(SMALL)


def test_the_build_is_deterministic(built: lab.LabDataset) -> None:
    again = lab.build(SMALL)
    assert lab.vectors_sha256(again.vectors) == lab.vectors_sha256(built.vectors)
    assert lab.events_sha256(again.events) == lab.events_sha256(built.events)
    assert again.labels == built.labels


def test_events_are_replayed_on_time(built: lab.LabDataset) -> None:
    assert all(event.received_at == event.timestamp for event in built.events)
    vector = built.vectors[len(built.vectors) // 2]
    assert vector.known_at == vector.window_end


def test_vectors_equal_extraction_over_the_whole_history(built: lab.LabDataset) -> None:
    by_id = {event.event_id: event for event in built.events}
    for vector in built.vectors[:: max(1, len(built.vectors) // 40)]:
        event = by_id[vector.event_id]
        expected = extract_feature_vector(built.events, ObservationPoint.for_event(event))
        assert vector.to_vector() == expected


def test_labels_never_reach_the_features(built: lab.LabDataset) -> None:
    # Vectors are a function of the events alone: computing them again from the events,
    # with no labels anywhere in reach, gives the same vectors.
    assert lab.feature_vectors(built.events) == built.vectors
    assert all(set(event.metadata) == {"simulated", "lab_run"} for event in built.events)


def test_ground_truth_matches_the_generator(built: lab.LabDataset) -> None:
    run = generate(SMALL)
    truth = {label.event_id: label.label for label in run.labels}
    for vector in built.vectors:
        assert built.labels[vector.id] == int(truth[vector.event_id] == "malicious")
        assert (vector.id in built.group) == bool(built.labels[vector.id])


def test_partitions_follow_the_cutoffs_embargo_and_groups(built: lab.LabDataset) -> None:
    parts = lab.partition(built, cutoff_days=CUTOFFS)
    cutoffs = [SMALL.start + timedelta(days=day) for day in CUTOFFS]
    seen: set[str] = set()
    for index, name in enumerate(lab.PARTITIONS):
        low = SMALL.start if index == 0 else cutoffs[index - 1] + lab.EMBARGO
        rows = parts.parts[name]
        assert all(low <= row.window_end < cutoffs[index] for row in rows)
        assert all(row.known_at < cutoffs[index] for row in rows)
        groups = {built.group[row.id] for row in rows if row.id in built.group}
        assert not groups & seen
        seen |= groups
    placed = sum(len(rows) for rows in parts.parts.values())
    assert placed + parts.embargoed + sum(parts.group_purged.values()) == len(built.vectors)


def test_three_way_partitioning_agrees_with_the_adis_split(built: lab.LabDataset) -> None:
    plan = SplitPlan(
        since=SMALL.start,
        train_until=SMALL.start + timedelta(days=7),
        validation_until=SMALL.start + timedelta(days=8),
        test_until=SMALL.start + timedelta(days=9),
        embargo_seconds=lab.EMBARGO.total_seconds(),
    )
    adis = split_vectors(built.vectors, plan)
    ours = lab.partition(
        built,
        cutoff_days=(7, 8, 9),
        names=("TRAIN", "CAL", "VAL"),
    )
    assert ours.parts["TRAIN"] == adis.training
    # ADIS has no attack groups: its later partitions hold ours plus the purged rows.
    assert {row.id for row in ours.parts["CAL"]} <= {row.id for row in adis.validation}
    assert len(adis.validation) - len(ours.parts["CAL"]) == ours.group_purged["CAL"]


def test_the_first_partition_must_cover_the_calendar(built: lab.LabDataset) -> None:
    with pytest.raises(DatasetError, match="weekday"):
        lab.partition(built, cutoff_days=(2, 8, 9, 10))
