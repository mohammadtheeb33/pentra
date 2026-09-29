"""Deterministic DBSCAN over final anomalies, with metadata, explanations and quality.

- **Determinism.** Inputs are ordered by anomaly id before fitting, so the same set
  of anomalies yields the same labels, core points and border assignments whatever
  order they arrived in. Bootstrap stability uses a seeded generator.
- **Identity.** The run id is a UUIDv5 of the algorithm, feature set, parameters,
  window and the sorted input ids, so re-running an identical run is idempotent. A
  cluster id is a UUIDv5 of the run id and its sorted member ids.
- **Quality without labels.** Silhouette, Davies-Bouldin and Calinski-Harabasz over
  clustered points (noise excluded), noise ratio, cluster radii and separation, and
  clusterwise bootstrap stability: the mean best Jaccard similarity of each cluster
  with the clusters of DBSCAN refits on seeded subsamples (Hennig, 2007). Undefined
  measures are ``None``, never guessed.
- **No action.** The result describes groups of anomalies; it carries no decision and
  this module imports nothing that could act on it.
"""

import hashlib
import json
import math
from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from typing import Final
from uuid import UUID, uuid5

import numpy as np
import numpy.typing as npt
from pydantic import JsonValue
from sklearn.cluster import DBSCAN
from sklearn.metrics import calinski_harabasz_score, davies_bouldin_score, silhouette_score

from packages.clustering.contracts import (
    AnomalyPoint,
    Cluster,
    ClusterExplanation,
    ClusteringParameters,
    ClusteringRun,
    ExplanationCode,
    FeatureEffect,
)
from packages.clustering.representation import CLUSTER_FEATURES, decode, encode

RUN_NAMESPACE: Final = UUID("7f3c9e0a-4b1d-5c2e-9a6f-2d8b1e4c7a90")

SIMILAR_WITHIN: Final = 0.05
"""Feature effects smaller than this (orders of magnitude, about 12%) read as similar."""

MAJORITY: Final = 0.5
"""A reason or top feature is characteristic when at least half of the members have it."""

_DIGITS: Final = 6

Matrix = npt.NDArray[np.float64]
Labels = npt.NDArray[np.int64]


def cluster_anomalies(
    points: Sequence[AnomalyPoint],
    parameters: ClusteringParameters,
    *,
    window_start: datetime,
    window_end: datetime,
) -> ClusteringRun:
    """Cluster ``points`` with DBSCAN and describe every cluster.

    Raises:
        ValueError: Duplicate anomalies, or an invalid window, parameters or point.
    """
    parameters = ClusteringParameters.model_validate(parameters.model_dump())
    ordered = sorted(
        (AnomalyPoint.model_validate(point.model_dump()) for point in points),
        key=lambda point: point.anomaly_result_id.bytes,
    )
    ids = [point.anomaly_result_id for point in ordered]
    if len(set(ids)) != len(ids):
        raise ValueError("an anomaly may be clustered only once per run")
    input_sha256 = hashlib.sha256("\n".join(str(item) for item in ids).encode()).hexdigest()
    run_id = uuid5(
        RUN_NAMESPACE,
        json.dumps(
            {
                "parameters": parameters.model_dump(mode="json"),
                "window_start": window_start.isoformat(),
                "window_end": window_end.isoformat(),
                "input_sha256": input_sha256,
            },
            sort_keys=True,
            separators=(",", ":"),
        ),
    )
    matrix: Matrix = (
        np.vstack([encode(point.features) for point in ordered])
        if ordered
        else np.empty((0, len(CLUSTER_FEATURES)))
    )
    labels, core = _dbscan(matrix, parameters)
    members = {
        int(label): np.flatnonzero(labels == label) for label in sorted(set(labels.tolist()) - {-1})
    }
    stability = _stability(matrix, members, parameters)
    run_median = np.median(matrix, axis=0) if len(matrix) else np.zeros(len(CLUSTER_FEATURES))
    clusters = tuple(
        _describe(
            run_id,
            label,
            indices,
            ordered,
            matrix,
            core,
            run_median,
            stability[label],
            parameters,
        )
        for label, indices in members.items()
    )
    return ClusteringRun(
        id=run_id,
        parameters=parameters,
        window_start=window_start,
        window_end=window_end,
        input_sha256=input_sha256,
        input_count=len(ordered),
        noise_ids=tuple(ids[index] for index in np.flatnonzero(labels == -1)),
        clusters=clusters,
        quality=_quality(matrix, labels, clusters, parameters),
    )


def _dbscan(
    matrix: Matrix, parameters: ClusteringParameters
) -> tuple[Labels, npt.NDArray[np.bool_]]:
    if len(matrix) == 0:
        return np.empty(0, dtype=np.int64), np.empty(0, dtype=np.bool_)
    model = DBSCAN(
        eps=parameters.eps,
        min_samples=parameters.min_samples,
        metric=parameters.metric,
        n_jobs=1,
    ).fit(matrix)
    core = np.zeros(len(matrix), dtype=np.bool_)
    core[model.core_sample_indices_] = True
    return np.asarray(model.labels_, dtype=np.int64), core


def _stability(
    matrix: Matrix, members: dict[int, npt.NDArray[np.intp]], parameters: ClusteringParameters
) -> dict[int, float | None]:
    """Mean best Jaccard similarity of each cluster over seeded subsample refits."""
    count = len(matrix)
    size = max(parameters.min_samples, round(parameters.stability_fraction * count))
    if parameters.stability_rounds == 0 or not members or size >= count:
        return dict.fromkeys(members)
    rng = np.random.default_rng(parameters.seed)
    scores: dict[int, list[float]] = {label: [] for label in members}
    for _ in range(parameters.stability_rounds):
        sample = np.sort(rng.choice(count, size=size, replace=False))
        sample_labels, _ = _dbscan(matrix[sample], parameters)
        refit = np.full(count, -2, dtype=np.int64)  # -2: not sampled, -1: noise
        refit[sample] = sample_labels
        for label, indices in members.items():
            present = indices[refit[indices] != -2]
            if len(present) == 0:
                continue
            best = 0.0
            for candidate in set(refit[present].tolist()) - {-1}:
                together = int(np.count_nonzero(refit[present] == candidate))
                union = len(present) + int(np.count_nonzero(refit == candidate)) - together
                best = max(best, together / union)
            scores[label].append(best)
    return {label: (float(np.mean(values)) if values else None) for label, values in scores.items()}


def _describe(
    run_id: UUID,
    label: int,
    indices: npt.NDArray[np.intp],
    ordered: Sequence[AnomalyPoint],
    matrix: Matrix,
    core: npt.NDArray[np.bool_],
    run_median: Matrix,
    stability: float | None,
    parameters: ClusteringParameters,
) -> Cluster:
    points = [ordered[index] for index in indices]
    member_ids = tuple(point.anomaly_result_id for point in points)
    coordinates = matrix[indices]
    centroid = coordinates.mean(axis=0)
    distances = np.linalg.norm(coordinates - centroid, axis=1)
    scores = [point.final_score for point in points]
    hosts = {point.host_id for point in points}
    return Cluster(
        id=uuid5(run_id, "\n".join(str(item) for item in member_ids)),
        label=label,
        member_ids=member_ids,
        core_ids=tuple(ordered[index].anomaly_result_id for index in indices if core[index]),
        distances=tuple(_round(value) for value in distances),
        size=len(points),
        host_count=len(hosts),
        first_seen=min(point.observed_at for point in points),
        last_seen=max(point.observed_at for point in points),
        # Rounding must not lift the mean above the maximum.
        mean_anomaly_score=min(_round(math.fsum(scores) / len(scores)), max(scores)),
        max_anomaly_score=max(scores),
        centroid={
            name: _round(value) for name, value in zip(CLUSTER_FEATURES, centroid, strict=True)
        },
        radius=_round(float(distances.mean())),
        stability=None if stability is None else _round(stability),
        explanation=_explain(points, coordinates, run_median, len(hosts), stability, parameters),
    )


def _explain(
    points: Sequence[AnomalyPoint],
    coordinates: Matrix,
    run_median: Matrix,
    host_count: int,
    stability: float | None,
    parameters: ClusteringParameters,
) -> ClusterExplanation:
    median = np.median(coordinates, axis=0)
    effects = median - run_median
    ranked = sorted(
        range(len(CLUSTER_FEATURES)),
        key=lambda axis: (-abs(float(effects[axis])), CLUSTER_FEATURES[axis]),
    )[: parameters.explanation_features]
    size = len(points)
    reasons = Counter(code for point in points for code in set(point.reason_codes))
    tops = Counter(name for point in points for name in set(point.statistical_top_features))
    reason_share = {code: _round(count / size) for code, count in sorted(reasons.items())}
    top_share = {name: _round(count / size) for name, count in sorted(tops.items())}
    codes: list[ExplanationCode] = ["MULTI_HOST" if host_count > 1 else "SINGLE_HOST"]
    if reason_share.get("MULTI_MODEL_AGREEMENT", 0.0) >= MAJORITY:
        codes.append("HIGH_DETECTOR_AGREEMENT")
    if reason_share.get("STATISTICAL_WARMUP", 0.0) >= MAJORITY:
        codes.append("STATISTICAL_WARMUP_DOMINANT")
    if stability is None:
        codes.append("STABILITY_NOT_EVALUATED")
    else:
        codes.append("STABLE" if stability >= parameters.min_stability else "UNSTABLE")
    return ClusterExplanation(
        codes=tuple(codes),
        distinguishing_features=tuple(
            FeatureEffect(
                feature=CLUSTER_FEATURES[axis],
                direction=(
                    "similar"
                    if abs(float(effects[axis])) < SIMILAR_WITHIN
                    else "higher"
                    if effects[axis] > 0
                    else "lower"
                ),
                effect_orders_of_magnitude=_round(float(effects[axis])),
                cluster_median=_round(max(decode(float(median[axis])), 0.0)),
                run_median=_round(max(decode(float(run_median[axis])), 0.0)),
            )
            for axis in ranked
        ),
        reason_code_share=reason_share,
        statistical_top_feature_share=top_share,
    )


def _quality(
    matrix: Matrix,
    labels: Labels,
    clusters: Sequence[Cluster],
    parameters: ClusteringParameters,
) -> dict[str, JsonValue]:
    count = len(matrix)
    clustered = labels >= 0
    kept = int(np.count_nonzero(clustered))
    sizes = sorted(cluster.size for cluster in clusters)
    quality: dict[str, JsonValue] = {
        "input_count": count,
        "cluster_count": len(clusters),
        "clustered_count": kept,
        "noise_count": count - kept,
        "noise_ratio": _round((count - kept) / count) if count else None,
        "cluster_size_min": sizes[0] if sizes else None,
        "cluster_size_median": _round(float(np.median(sizes))) if sizes else None,
        "cluster_size_max": sizes[-1] if sizes else None,
        "silhouette": None,
        "davies_bouldin": None,
        "calinski_harabasz": None,
        "mean_radius": (
            _round(math.fsum(cluster.radius for cluster in clusters) / len(clusters))
            if clusters
            else None
        ),
        "min_centroid_separation": None,
        "mean_stability": None,
        "unstable_cluster_count": None,
    }
    if 2 <= len(clusters) <= kept - 1:
        points, assigned = matrix[clustered], labels[clustered]
        sample = parameters.silhouette_sample_size
        try:
            quality["silhouette"] = _round(
                float(
                    silhouette_score(
                        points,
                        assigned,
                        sample_size=sample if sample < kept else None,
                        random_state=parameters.seed,
                    )
                )
            )
        except ValueError:  # a sample may hold a single cluster
            quality["silhouette"] = None
        quality["davies_bouldin"] = _round(float(davies_bouldin_score(points, assigned)))
        quality["calinski_harabasz"] = _round(float(calinski_harabasz_score(points, assigned)))
    if len(clusters) >= 2:
        centroids = np.array(
            [[cluster.centroid[name] for name in CLUSTER_FEATURES] for cluster in clusters]
        )
        gaps = np.linalg.norm(centroids[:, None, :] - centroids[None, :, :], axis=2)
        quality["min_centroid_separation"] = _round(
            float(gaps[np.triu_indices(len(clusters), k=1)].min())
        )
    evaluated = [cluster.stability for cluster in clusters if cluster.stability is not None]
    if evaluated:
        quality["mean_stability"] = _round(math.fsum(evaluated) / len(evaluated))
        quality["unstable_cluster_count"] = sum(
            value < parameters.min_stability for value in evaluated
        )
    return quality


def _round(value: float) -> float:
    if not math.isfinite(value):
        raise ValueError("clustering produced a non-finite value")
    return round(value, _DIGITS)
