"""The real ADIS detectors and fusion on ADIS-LAB-v1 (plan §3.1).

Training uses ``ml.training.isolation_forest.train`` and ``ml.training.autoencoder.train``
on TRAIN, CAL and VAL only, with an ADIS ``SplitPlan`` whose validation is CAL and whose
test is VAL: the locked test is never passed to a training function. Scoring uses the
trained models' inference, ``packages.statistical.baseline.StatisticalDetector`` over
each host's earlier vectors, and ``packages.fusion.engine.fuse``.
"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Final
from uuid import UUID, uuid5

import numpy as np
from numpy.typing import NDArray

from ml.datasets.benchmarks.lab import CUTOFF_DAYS, EMBARGO, LabDataset, LabPartitions
from ml.training.autoencoder import AETrainingResult
from ml.training.autoencoder import train as train_autoencoder
from ml.training.isolation_forest import TrainingResult
from ml.training.isolation_forest import train as train_forest
from ml.training.split import SplitPlan
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.autoencoder.model import AutoencoderModel
from packages.config import FusionSettings, StatisticalSettings
from packages.detection.model import ForestParameters, IsolationForestModel
from packages.features import MAX_AGGREGATION_WINDOW, EventFeatureVector, FeatureVector
from packages.fusion.contracts import Contribution, ModelIdentity
from packages.fusion.engine import fuse
from packages.fusion.policy import FusionPolicy
from packages.statistical.baseline import EPOCH, StatisticalDetector

IF_VERSION: Final = "p7-lab-if-v1"
AE_VERSION: Final = "p7-lab-ae-v1"
_RESULT_NAMESPACE: Final = UUID("5d0c1a7e-93f2-4b68-a1c4-2e8f7b3d9a51")


def default_policy() -> FusionPolicy:
    """The ``weighted-mean-v3`` fusion policy with the ``FUSION_*`` defaults.

    Pinned to ``v3`` when ``v4`` became the default (2026-10-27) so recorded evaluations
    recompute unchanged; ``v4`` adds danger escalation, evaluated separately
    (``ml.evaluation.detection.real_network``).
    """
    return FusionPolicy.from_settings(
        FusionSettings.model_validate({"fusion_algorithm": "weighted-mean-v3"})
    )


def default_statistics() -> StatisticalSettings:
    """The statistical detector's default configuration (environment ignored)."""
    return StatisticalSettings.model_validate({})


def training_plan(dataset: LabDataset) -> SplitPlan:
    """ADIS plan: train = TRAIN, validation = CAL, test = VAL (the locked test is absent)."""
    start = dataset.config.start
    return SplitPlan(
        since=start,
        train_until=start + timedelta(days=CUTOFF_DAYS[0]),
        validation_until=start + timedelta(days=CUTOFF_DAYS[1]),
        test_until=start + timedelta(days=CUTOFF_DAYS[2]),
        embargo_seconds=EMBARGO.total_seconds(),
    )


@dataclass(frozen=True, slots=True)
class LabModels:
    """The two trained models and their training reports."""

    forest: TrainingResult
    autoencoder: AETrainingResult


def train_models(
    dataset: LabDataset,
    parts: LabPartitions,
    *,
    if_version: str = IF_VERSION,
    ae_version: str = AE_VERSION,
    ae_parameters: AEParameters | None = None,
    reason: str = "ADIS-LAB-v1 ground truth selects benign rows (Phase 7 evaluation)",
) -> LabModels:
    """Train both models with the ADIS defaults (or ``ae_parameters``) on TRAIN/CAL/VAL only."""
    records = [*parts.parts["TRAIN"], *parts.parts["CAL"], *parts.parts["VAL"]]
    plan = training_plan(dataset)
    forest = train_forest(
        records, plan=plan, model_version=if_version, parameters=ForestParameters()
    )
    autoencoder = train_autoencoder(
        records,
        plan=plan,
        model_version=ae_version,
        normal_policy=NormalDataPolicy(mode="labels", reason=reason),
        parameters=ae_parameters or AEParameters(),
        labels={vector.id: dataset.labels[vector.id] for vector in records},
    )
    return LabModels(forest, autoencoder)


class HostHistory:
    """Each host's vectors in time order, for causal statistical baselines.

    ``candidates`` returns, for a vector, the latest earlier vector of each five-minute
    bucket in the detector's history window: exactly the points
    ``StatisticalDetector.select_history`` can choose from (it keeps one point per
    bucket, the latest), without passing it thousands of redundant rows.
    """

    def __init__(self, vectors: Sequence[EventFeatureVector]) -> None:
        by_host: dict[str, list[EventFeatureVector]] = defaultdict(list)
        for vector in vectors:
            by_host[vector.host_id].append(vector)
        self._vectors: dict[str, list[FeatureVector]] = {}
        self._times: dict[str, list[float]] = {}
        self._known: dict[str, list[float]] = {}
        self._buckets: dict[str, NDArray[np.int64]] = {}
        for host, rows in by_host.items():
            rows.sort(key=lambda row: (row.window_end, row.known_at, row.id))
            self._vectors[host] = [row.to_vector() for row in rows]
            self._times[host] = [row.window_end.timestamp() for row in rows]
            self._known[host] = [row.known_at.timestamp() for row in rows]
            self._buckets[host] = np.asarray(
                [(row.window_end - EPOCH) // MAX_AGGREGATION_WINDOW for row in rows],
                dtype=np.int64,
            )

    def candidates(self, current: EventFeatureVector, history_seconds: int) -> list[FeatureVector]:
        """The per-bucket latest eligible earlier vectors of ``current``'s host."""
        times = self._times[current.host_id]
        known = self._known[current.host_id]
        rows = self._vectors[current.host_id]
        buckets = self._buckets[current.host_id]
        as_of = current.window_end.timestamp()
        cutoff = as_of - MAX_AGGREGATION_WINDOW.total_seconds()
        low = bisect_left(times, as_of - history_seconds)
        high = bisect_right(times, cutoff)
        chosen: list[FeatureVector] = []
        limit = current.known_at.timestamp()
        previous_bucket: int | None = None
        for index in range(high - 1, low - 1, -1):
            if known[index] >= limit:
                continue
            bucket = int(buckets[index])
            if bucket != previous_bucket:
                chosen.append(rows[index])
                previous_bucket = bucket
        chosen.reverse()
        return chosen


@dataclass(frozen=True, slots=True)
class LabScores:
    """Per-vector scores of one partition (NaN: the statistical detector abstained)."""

    vector_ids: tuple[UUID, ...]
    isolation_forest: NDArray[np.float64]
    autoencoder: NDArray[np.float64]
    statistical: NDArray[np.float64]
    fusion: NDArray[np.float64]


def _result_id(name: str, vector: EventFeatureVector) -> UUID:
    return uuid5(_RESULT_NAMESPACE, f"{name}/{vector.id}")


def score_partition(
    rows: Sequence[EventFeatureVector],
    forest: IsolationForestModel,
    autoencoder: AutoencoderModel,
    history: HostHistory,
    *,
    policy: FusionPolicy,
    statistics: StatisticalSettings,
) -> LabScores:
    """Score ``rows`` with every detector and fuse them with the real ``fuse``."""
    vectors = [row.to_vector() for row in rows]
    forest_scores = np.asarray([s.anomaly_score for s in forest.score_many(vectors)])
    ae_scores = np.asarray([s.anomaly_score for s in autoencoder.score_many(vectors)])
    detector = StatisticalDetector(statistics)
    stat_scores = np.full(len(rows), np.nan)
    fused = np.empty(len(rows))
    forest_identity = ModelIdentity(name="isolation_forest", version=forest.metadata.model_version)
    ae_identity = ModelIdentity(name="autoencoder", version=autoencoder.metadata.model_version)
    for index, (row, vector) in enumerate(zip(rows, vectors, strict=True)):
        evaluation = detector.score(
            vector, history.candidates(row, statistics.statistical_history_seconds)
        )
        statistical = Contribution(
            score=None if evaluation.insufficient_history else evaluation.statistical_anomaly_score,
            missing_reason="insufficient_history" if evaluation.insufficient_history else None,
            model=ModelIdentity(
                name="statistical",
                version=evaluation.algorithm_version,
                policy_fingerprint=evaluation.policy_fingerprint,
                baseline_fingerprint=evaluation.baseline_fingerprint,
            ),
            result_id=_result_id("statistical", row),
            result=None,
        )
        if not evaluation.insufficient_history:
            stat_scores[index] = evaluation.statistical_anomaly_score
        result = fuse(
            row,
            {
                "isolation_forest": Contribution(
                    score=float(forest_scores[index]),
                    missing_reason=None,
                    model=forest_identity,
                    result_id=_result_id("isolation_forest", row),
                    result=None,
                ),
                "autoencoder": Contribution(
                    score=float(ae_scores[index]),
                    missing_reason=None,
                    model=ae_identity,
                    result_id=_result_id("autoencoder", row),
                    result=None,
                ),
                "statistical": statistical,
            },
            policy,
        )
        fused[index] = result.final_anomaly_score
    return LabScores(
        vector_ids=tuple(row.id for row in rows),
        isolation_forest=forest_scores,
        autoencoder=ae_scores,
        statistical=stat_scores,
        fusion=fused,
    )


def blocks(rows: Sequence[EventFeatureVector]) -> NDArray[np.int64]:
    """Bootstrap blocks: one per (host, UTC hour) of the observation time."""
    keys = [f"{row.host_id}/{row.window_end:%Y%m%d%H}" for row in rows]
    _, inverse = np.unique(np.asarray(keys), return_inverse=True)
    return inverse.astype(np.int64)


def truth(
    dataset: LabDataset, rows: Sequence[EventFeatureVector]
) -> tuple[NDArray[np.int8], NDArray[np.str_]]:
    """Ground truth and family of ``rows`` (looked up after scoring)."""
    return (
        np.asarray([dataset.labels[row.id] for row in rows], dtype=np.int8),
        np.asarray([dataset.family[row.id] for row in rows], dtype=np.str_),
    )


def incidents(
    dataset: LabDataset,
    rows: Sequence[EventFeatureVector],
    scores: NDArray[np.float64],
    threshold: float | None,
    *,
    strict: bool,
) -> dict[str, float | int | None]:
    """Attack-level detection at a threshold: share detected, event-time delay (seconds).

    ``strict`` flags ``score > threshold``, otherwise ``score >= threshold``: the same
    rule as the operating point's.
    """
    attacks = {f"attack-{index}": attack for index, attack in enumerate(dataset.attacks)}
    first_flag: dict[str, float] = {}
    present: set[str] = set()
    for row, score in zip(rows, scores, strict=True):
        group = dataset.group.get(row.id)
        if group is None:
            continue
        present.add(group)
        hit = score > threshold if strict else score >= threshold
        if threshold is not None and not np.isnan(score) and hit:
            delay = (row.window_end - attacks[group].start).total_seconds()
            first_flag[group] = min(first_flag.get(group, delay), delay)
    delays = sorted(first_flag.values())
    return {
        "attacks": len(present),
        "detected": len(first_flag),
        "detection_rate": len(first_flag) / len(present) if present else None,
        "delay_mean_seconds": float(np.mean(delays)) if delays else None,
        "delay_median_seconds": float(np.median(delays)) if delays else None,
        "delay_max_seconds": float(max(delays)) if delays else None,
    }


def examples(
    dataset: LabDataset,
    rows: Sequence[EventFeatureVector],
    scores: NDArray[np.float64],
    threshold: float | None,
    *,
    count: int = 5,
) -> dict[str, list[Mapping[str, object]]]:
    """The highest-scoring false positives and lowest-scoring false negatives.

    Synthetic lab vectors hold only counts and calendar values; no payload exists.
    """
    labels = np.asarray([dataset.labels[row.id] for row in rows])
    flagged = np.zeros(len(rows), dtype=np.bool_) if threshold is None else scores >= threshold
    fp = np.flatnonzero(flagged & (labels == 0))
    fn = np.flatnonzero(~flagged & (labels == 1))

    def describe(index: int) -> Mapping[str, object]:
        row = rows[int(index)]
        return {
            "host_id": row.host_id,
            "window_end": row.window_end.isoformat(),
            "family": dataset.family[row.id],
            "score": float(scores[int(index)]),
            "features": dict(row.features),
        }

    return {
        "false_positives": [describe(i) for i in fp[np.argsort(-scores[fp])][:count]],
        "false_negatives": [describe(i) for i in fn[np.argsort(scores[fn])][:count]],
    }
