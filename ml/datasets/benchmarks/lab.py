"""ADIS-LAB-v1 and -v2: synthetic lab runs as labelled feature vectors.

ADIS-LAB-v1 (Phase 7 plan) is the base profile with feature set 1.0; ADIS-LAB-v2
(remediation plan) adds the operations profile and uses feature set 2.0.

``ml.datasets.lab_scenarios`` generates benign host activity with injected attacks and
the ground truth. This module replays that run *on time* (each event received when it
happened: ``received_at = timestamp``; the generator leaves ``received_at`` at generation
time, which no deployment would observe) and computes one feature vector per event with
the reference extractor (``packages.features.extract_feature_vector``), exactly as the
feature generator does for an event it receives.

Vectors are computed from events alone: :func:`feature_vectors` has no label parameter.
Labels, families and attack groups are attached afterwards, keyed by vector id.
"""

import hashlib
from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final
from uuid import UUID

import numpy as np

from ml.datasets.benchmarks.common import DatasetError, DatasetId, TabularDataset
from ml.datasets.benchmarks.labels import normalize
from ml.datasets.lab_scenarios import AttackWindow, LabScenarioConfig, generate
from ml.datasets.normal import fingerprint
from ml.training.split import calendar_coverage
from packages.calibration import EventLabel
from packages.events.canonical import (
    AnyCanonicalEvent,
    parse_canonical_event,
    serialize_canonical_event,
)
from packages.features import (
    FEATURE_SET_V2,
    FEATURE_SET_VERSION,
    MAX_AGGREGATION_WINDOW,
    EventFeatureVector,
    ObservationPoint,
    extract_feature_vector,
    feature_names,
)

BUILDER_VERSION: Final = "adis-lab-builder-v1"
LAB_CONFIG: Final = LabScenarioConfig(
    run_id="p7-lab-v1",
    start=datetime(2026, 6, 1, tzinfo=UTC),
    duration_minutes=21 * 24 * 60,
    hosts=5,
    benign_interval_seconds=60.0,
    attacks=160,
    attack_free_minutes=0,
    seed=7,
)
"""The run frozen by docs/PHASE_7_EVALUATION_PLAN.md §3.1."""
LAB_V2_CONFIG: Final = LabScenarioConfig(
    run_id="p7r-lab-v2",
    start=datetime(2026, 7, 6, tzinfo=UTC),
    duration_minutes=21 * 24 * 60,
    hosts=5,
    benign_interval_seconds=60.0,
    attacks=160,
    attack_free_minutes=0,
    seed=11,
    profile="operations",
)
"""The run frozen by docs/PHASE_7_REMEDIATION_PLAN.md §1.3 (feature set 2.0)."""
LAB_V2_FEATURE_SET: Final = FEATURE_SET_V2
PARTITIONS: Final = ("TRAIN", "CAL", "VAL", "TEST")
CUTOFF_DAYS: Final = (10, 13, 17, 21)
EMBARGO: Final = timedelta(seconds=600)


@dataclass(frozen=True, slots=True)
class LabDataset:
    """The vectors of one lab run and their ground truth, keyed by vector id."""

    config: LabScenarioConfig
    events: tuple[AnyCanonicalEvent, ...]
    vectors: tuple[EventFeatureVector, ...]
    labels: Mapping[UUID, int]
    family: Mapping[UUID, str]
    group: Mapping[UUID, str]
    """The attack (``attack-<n>``) a malicious vector belongs to."""
    attacks: tuple[AttackWindow, ...]


def on_time(events: Sequence[AnyCanonicalEvent]) -> tuple[AnyCanonicalEvent, ...]:
    """The events as received the moment they happened (``received_at = timestamp``).

    The generator leaves ``trace_id`` to a random default; the replay derives it from the
    event id so the replayed events are byte-identical on every build.
    """
    replayed: list[AnyCanonicalEvent] = []
    for event in events:
        document = event.model_dump(mode="json")
        document["received_at"] = document["timestamp"]
        document["trace_id"] = event.event_id.hex
        replayed.append(parse_canonical_event(document))
    return tuple(replayed)


def feature_vectors(
    events: Sequence[AnyCanonicalEvent], *, feature_set_version: str = FEATURE_SET_VERSION
) -> tuple[EventFeatureVector, ...]:
    """One vector per event, observed at the event (``ObservationPoint.for_event``).

    Only the event's host's events of the longest window up to the event's time are
    passed to the extractor; the extractor ignores anything else, so the result equals
    extraction over the whole history.
    """
    by_host: dict[str, list[AnyCanonicalEvent]] = defaultdict(list)
    for event in events:
        if event.host_id is None:
            raise DatasetError("a lab event without a host")
        by_host[event.host_id].append(event)
    vectors: list[EventFeatureVector] = []
    for host_events in by_host.values():
        host_events.sort(key=lambda item: (min(item.timestamp, item.received_at), item.event_id))
        times = [min(item.timestamp, item.received_at) for item in host_events]
        for event in host_events:
            at = ObservationPoint.for_event(event)
            low = bisect_left(times, at.as_of - MAX_AGGREGATION_WINDOW)
            high = bisect_right(times, at.as_of)
            vector = extract_feature_vector(
                host_events[low:high], at, feature_set_version=feature_set_version
            )
            vectors.append(EventFeatureVector.from_vector(event.event_id, vector))
    return tuple(sorted(vectors, key=lambda item: (item.window_end, item.id)))


def attack_of(event: AnyCanonicalEvent, attacks: Sequence[AttackWindow]) -> int | None:
    """Index of the injected attack whose labelling window holds ``event`` (generator rule)."""
    moment = min(event.timestamp, event.received_at)
    for index, attack in enumerate(attacks):
        if (
            attack.host_id == event.host_id
            and attack.start <= moment <= attack.end + MAX_AGGREGATION_WINDOW
        ):
            return index
    return None


def build(
    config: LabScenarioConfig = LAB_CONFIG, *, feature_set_version: str = FEATURE_SET_VERSION
) -> LabDataset:
    """Generate the run, replay it on time, extract vectors, then attach ground truth.

    Every lab run shares the lab label vocabulary (the ``adis_lab_v1`` label map).

    Raises:
        DatasetError: The recomputed attack membership disagrees with the generator's
            labels (the two must agree event for event).
    """
    run = generate(config)
    events = on_time(run.events)
    vectors = feature_vectors(events, feature_set_version=feature_set_version)
    truth: dict[UUID, EventLabel] = {label.event_id: label for label in run.labels}
    by_event = {event.event_id: event for event in events}
    labels: dict[UUID, int] = {}
    family: dict[UUID, str] = {}
    group: dict[UUID, str] = {}
    for vector in vectors:
        label = truth[vector.event_id]
        binary, name = normalize("adis_lab_v1", label.scenario)
        attack = attack_of(by_event[vector.event_id], run.attacks)
        if (attack is not None) != (label.label == "malicious") or binary != (
            label.label == "malicious"
        ):
            raise DatasetError("attack membership disagrees with the generator's labels")
        labels[vector.id] = binary
        family[vector.id] = name
        if attack is not None:
            group[vector.id] = f"attack-{attack}"
    return LabDataset(config, events, vectors, labels, family, group, run.attacks)


def as_table(dataset: LabDataset, *, dataset_id: DatasetId = "adis_lab_v1") -> TabularDataset:
    """The vectors as a table (features in catalog order), for audits and checksums."""
    hosts = tuple(sorted({vector.host_id for vector in dataset.vectors}))
    host_index = {host: index for index, host in enumerate(hosts)}
    count = len(dataset.vectors)
    versions = {vector.feature_schema_version for vector in dataset.vectors}
    if len(versions) > 1:
        raise DatasetError("a lab dataset holds one feature set")
    names = feature_names(versions.pop() if versions else FEATURE_SET_VERSION)
    return TabularDataset(
        dataset_id=dataset_id,
        sources=hosts,
        feature_names=names,
        numeric=np.asarray(
            [[float(v.features[name]) for name in names] for v in dataset.vectors],
            dtype=np.float64,
        ).reshape(count, len(names)),
        categorical_names=(),
        categorical=np.empty((count, 0), dtype=np.str_),
        labels=np.asarray([dataset.family[v.id] for v in dataset.vectors], dtype=np.str_),
        binary=np.asarray([dataset.labels[v.id] for v in dataset.vectors], dtype=np.int8),
        family=np.asarray([dataset.family[v.id] for v in dataset.vectors], dtype=np.str_),
        source=np.asarray([host_index[v.host_id] for v in dataset.vectors], dtype=np.int16),
        row=np.arange(1, count + 1, dtype=np.int64),
    )


def events_sha256(events: Sequence[AnyCanonicalEvent]) -> str:
    """SHA-256 of the replayed events, serialized canonically, in time order."""
    digest = hashlib.sha256()
    for event in sorted(events, key=lambda item: (item.timestamp, str(item.event_id))):
        digest.update(serialize_canonical_event(event))
        digest.update(b"\n")
    return digest.hexdigest()


def vectors_sha256(vectors: Sequence[EventFeatureVector]) -> str:
    """SHA-256 of the vectors in partition order: the fingerprint ADIS training records."""
    return fingerprint(vectors)


@dataclass(frozen=True, slots=True)
class LabPartitions:
    """Vectors per partition (chronological) and what the split removed."""

    parts: Mapping[str, tuple[EventFeatureVector, ...]]
    embargoed: int
    group_purged: Mapping[str, int]


def partition(
    dataset: LabDataset,
    *,
    start: datetime | None = None,
    cutoff_days: Sequence[int] = CUTOFF_DAYS,
    embargo: timedelta = EMBARGO,
    names: Sequence[str] = PARTITIONS,
) -> LabPartitions:
    """Chronological purged partitions with attack-group purging.

    A vector belongs to partition *k* when its window ends in
    ``[cutoff[k-1] + embargo, cutoff[k])`` (the first partition starts at ``start``) and
    it was known before ``cutoff[k]``: the rule of ``ml.training.split.split_vectors``,
    generalized to four partitions. A later partition loses the rows of any attack already
    seen in an earlier one.
    """
    if len(cutoff_days) != len(names):
        raise ValueError("one cutoff per partition")
    origin = (start or dataset.config.start).astimezone(UTC)
    cutoffs = [origin + timedelta(days=day) for day in cutoff_days]
    parts: dict[str, list[EventFeatureVector]] = {name: [] for name in names}
    embargoed = 0
    for vector in dataset.vectors:
        placed = False
        for index, name in enumerate(names):
            low = origin if index == 0 else cutoffs[index - 1] + embargo
            if low <= vector.window_end < cutoffs[index] and vector.known_at < cutoffs[index]:
                parts[name].append(vector)
                placed = True
                break
        if not placed:
            embargoed += 1
    seen: set[str] = set()
    purged: dict[str, int] = {}
    for index, name in enumerate(names):
        rows = parts[name]
        if index:
            kept = [row for row in rows if dataset.group.get(row.id) not in seen]
            purged[name] = len(rows) - len(kept)
            parts[name] = kept
        seen |= {dataset.group[row.id] for row in parts[name] if row.id in dataset.group}
    coverage = calendar_coverage(parts[names[0]])
    if not coverage.complete:
        raise DatasetError("the first partition must cover every weekday and hour of day")
    return LabPartitions({name: tuple(rows) for name, rows in parts.items()}, embargoed, purged)
