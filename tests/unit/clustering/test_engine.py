"""DBSCAN runs: campaign recovery, determinism, identity, metadata, explanations, quality."""

import math
import random
from datetime import timedelta
from uuid import NAMESPACE_URL, UUID, uuid5

import pytest
from pydantic import ValidationError
from sklearn.metrics import adjusted_rand_score

from packages.clustering import CLUSTER_FEATURES, AnomalyPoint, ClusteringParameters, ClusteringRun
from packages.clustering.engine import MAJORITY, cluster_anomalies
from packages.config import ClusteringSettings
from tests.unit.clustering.samples import END, START, campaigns, exfiltration, point

PARAMETERS = ClusteringParameters()
QUIET = dict.fromkeys(CLUSTER_FEATURES, 0.0)


def run(points: list[AnomalyPoint], parameters: ClusteringParameters = PARAMETERS) -> ClusteringRun:
    return cluster_anomalies(points, parameters, window_start=START, window_end=END)


def assignment(result: ClusteringRun) -> dict[UUID, str]:
    labels = {member: f"cluster-{c.label}" for c in result.clusters for member in c.member_ids}
    labels.update({noise: f"noise-{noise}" for noise in result.noise_ids})
    return labels


def at(
    index: int,
    failed_logins: float,
    *,
    host: str = "h",
    score: float = 0.9,
    reasons: tuple[str, ...] = (),
) -> AnomalyPoint:
    """A point whose only non-zero feature is ``failed_logins_1m``."""
    return AnomalyPoint(
        anomaly_result_id=uuid5(NAMESPACE_URL, f"clustering-line/{index}"),
        host_id=host,
        observed_at=START + timedelta(minutes=index),
        detected_at=START + timedelta(minutes=index),
        final_score=score,
        features={**QUIET, "failed_logins_1m": failed_logins},
        reason_codes=reasons,
    )


# ---------------------------------------------------------------------------- campaigns


@pytest.mark.parametrize("seed", range(1, 9))
def test_synthetic_campaigns_are_recovered_exactly(seed: int) -> None:
    points, truth = campaigns(seed)

    result = run(points)

    ids = sorted(truth, key=str)
    expected = [truth[i] if truth[i] != "one_off" else f"one-off-{i}" for i in ids]
    predicted = assignment(result)
    assert adjusted_rand_score(expected, [predicted[i] for i in ids]) == 1.0
    assert len(result.clusters) == 3
    assert {truth[i] for i in result.noise_ids} == {"one_off"}
    for cluster in result.clusters:
        assert len({truth[member] for member in cluster.member_ids}) == 1  # never mixed


def test_the_input_order_never_changes_the_result() -> None:
    points, _ = campaigns(3)
    shuffled = points.copy()
    random.Random(9).shuffle(shuffled)

    assert run(shuffled) == run(points)


# ------------------------------------------------------------------------------ identity


def test_ids_are_content_addressed() -> None:
    points, _ = campaigns(1)
    first = run(points)

    assert run(points).id == first.id
    assert run(points[:-1]).id != first.id
    assert run(points, PARAMETERS.model_copy(update={"eps": 1.1})).id != first.id
    for window_start, window_end in (
        (START, END + timedelta(seconds=1)),
        (START - timedelta(seconds=1), END),
    ):
        shifted = cluster_anomalies(
            points, PARAMETERS, window_start=window_start, window_end=window_end
        )
        assert shifted.id != first.id
    assert len({cluster.id for cluster in first.clusters}) == len(first.clusters)
    assert first.input_sha256 == run(list(reversed(points))).input_sha256


def test_an_anomaly_is_clustered_at_most_once_per_run() -> None:
    points, _ = campaigns(1)
    with pytest.raises(ValueError, match="only once"):
        run([*points, points[0]])


def test_the_window_must_be_ordered() -> None:
    with pytest.raises(ValidationError, match="window_start"):
        cluster_anomalies([], PARAMETERS, window_start=END, window_end=START)


# ----------------------------------------------------------------------- DBSCAN bounds


def test_an_empty_window_has_no_clusters_and_undefined_quality() -> None:
    result = run([])
    assert (result.input_count, result.clusters, result.noise_ids) == (0, (), ())
    assert result.quality["noise_ratio"] is None
    assert result.quality["silhouette"] is None


def test_min_samples_is_the_smallest_cluster() -> None:
    parameters = PARAMETERS.model_copy(update={"min_samples": 4, "stability_rounds": 0})
    three = [at(index, 100) for index in range(3)]
    four = [at(index, 100) for index in range(4)]

    assert run(three, parameters).clusters == ()
    assert [cluster.size for cluster in run(four, parameters).clusters] == [4]


def test_eps_is_an_inclusive_neighbourhood_radius() -> None:
    # Groups at failed_logins_1m = 9 and 99: exactly one order of magnitude apart.
    points = [at(index, 9) for index in range(3)] + [at(index + 3, 99) for index in range(3)]
    inclusive = PARAMETERS.model_copy(update={"eps": 1.0, "stability_rounds": 0})
    below = PARAMETERS.model_copy(update={"eps": math.nextafter(1.0, 0.0), "stability_rounds": 0})

    assert [cluster.size for cluster in run(points, inclusive).clusters] == [6]
    assert sorted(cluster.size for cluster in run(points, below).clusters) == [3, 3]


# ------------------------------------------------------------------------------ metadata


def test_each_cluster_carries_its_metadata() -> None:
    points, _ = campaigns(2)
    result = run(points)
    by_id = {p.anomaly_result_id: p for p in points}

    for cluster in result.clusters:
        members = [by_id[member] for member in cluster.member_ids]
        assert cluster.size == len(members) == len(cluster.distances)
        assert cluster.host_count == len({m.host_id for m in members})
        assert (cluster.first_seen, cluster.last_seen) == (
            min(m.observed_at for m in members),
            max(m.observed_at for m in members),
        )
        assert cluster.max_anomaly_score == max(m.final_score for m in members)
        assert cluster.mean_anomaly_score <= cluster.max_anomaly_score
        assert set(cluster.core_ids) <= set(cluster.member_ids)
        assert cluster.radius == pytest.approx(sum(cluster.distances) / cluster.size, abs=1e-5)
        assert set(cluster.centroid) == set(CLUSTER_FEATURES)
    assert sum(c.size for c in result.clusters) + len(result.noise_ids) == len(points)


def test_explanations_name_the_distinguishing_behavior() -> None:
    points, truth = campaigns(1)
    result = run(points)

    top = {
        truth[c.member_ids[0]]: c.explanation.distinguishing_features[0] for c in result.clusters
    }
    assert (top["exfiltration"].feature, top["exfiltration"].direction) == (
        "bytes_sent_5m",
        "higher",
    )
    assert top["brute_force"].feature.startswith("failed_logins")
    assert top["port_scan"].feature in {
        "unique_destination_ports_5m",
        "connection_count_5m",
        "connection_count_1m",
    }
    for cluster in result.clusters:
        explanation = cluster.explanation
        assert len(explanation.distinguishing_features) == PARAMETERS.explanation_features
        assert "MULTI_HOST" in explanation.codes
        assert explanation.reason_code_share["MULTI_MODEL_AGREEMENT"] == 1.0
        assert "HIGH_DETECTOR_AGREEMENT" in explanation.codes
        brute = truth[cluster.member_ids[0]] == "brute_force"
        assert explanation.statistical_top_feature_share == (
            {"failed_logins_1m": 1.0} if brute else {}
        )


@pytest.mark.parametrize(("agreeing", "expected"), [(2, True), (1, False)])
def test_detector_agreement_needs_a_majority(agreeing: int, expected: bool) -> None:
    points = [
        at(index, 50, reasons=("MULTI_MODEL_AGREEMENT",) if index < agreeing else ())
        for index in range(4)
    ]
    [cluster] = run(points, PARAMETERS.model_copy(update={"stability_rounds": 0})).clusters
    assert cluster.explanation.reason_code_share.get("MULTI_MODEL_AGREEMENT", 0) == agreeing / 4
    assert ("HIGH_DETECTOR_AGREEMENT" in cluster.explanation.codes) is expected
    assert MAJORITY == 0.5


def test_warmup_dominated_and_single_host_clusters_are_labelled() -> None:
    points = [at(index, 50, reasons=("STATISTICAL_WARMUP",)) for index in range(3)]
    [cluster] = run(points, PARAMETERS.model_copy(update={"stability_rounds": 0})).clusters
    assert cluster.explanation.codes == (
        "SINGLE_HOST",
        "STATISTICAL_WARMUP_DOMINANT",
        "STABILITY_NOT_EVALUATED",
    )


def test_similar_features_are_not_called_distinguishing() -> None:
    [cluster] = run([at(index, 50) for index in range(3)]).clusters  # the whole run
    for effect in cluster.explanation.distinguishing_features:
        assert (effect.direction, effect.effect_orders_of_magnitude) == ("similar", 0.0)


# ------------------------------------------------------------------------------- quality


def test_quality_measures_are_reported_and_bounded() -> None:
    points, _ = campaigns(4)
    quality = run(points).quality

    assert quality["cluster_count"] == 3
    assert quality["noise_count"] == 8
    assert quality["noise_ratio"] == pytest.approx(8 / len(points), abs=1e-6)
    silhouette, davies_bouldin = quality["silhouette"], quality["davies_bouldin"]
    calinski_harabasz, separation = quality["calinski_harabasz"], quality["min_centroid_separation"]
    stability = quality["mean_stability"]
    assert isinstance(silhouette, float)
    assert 0.5 < silhouette <= 1
    assert isinstance(davies_bouldin, float)
    assert davies_bouldin >= 0
    assert isinstance(calinski_harabasz, float)
    assert calinski_harabasz > 0
    assert isinstance(separation, float)
    assert separation > PARAMETERS.eps
    assert isinstance(stability, float)
    assert 0.8 <= stability <= 1
    assert quality["unstable_cluster_count"] == 0


def test_separation_measures_are_undefined_for_a_single_cluster() -> None:
    quality = run([at(index, 50) for index in range(5)]).quality
    assert quality["cluster_count"] == 1
    for measure in ("silhouette", "davies_bouldin", "calinski_harabasz", "min_centroid_separation"):
        assert quality[measure] is None


def test_stability_is_seeded_and_can_be_switched_off() -> None:
    points, _ = campaigns(5)
    assert run(points) == run(points)  # same seed, same bootstrap
    off = run(points, PARAMETERS.model_copy(update={"stability_rounds": 0}))
    assert all(cluster.stability is None for cluster in off.clusters)
    assert off.quality["mean_stability"] is None
    assert all("STABILITY_NOT_EVALUATED" in c.explanation.codes for c in off.clusters)


def test_a_fragile_cluster_is_marked_unstable() -> None:
    # A thin chain whose links are exactly eps apart breaks apart under subsampling.
    chain = [at(index, 10 ** (index * 0.9) - 1) for index in range(6)]
    parameters = PARAMETERS.model_copy(update={"min_samples": 2, "min_stability": 0.95})
    [cluster] = run(chain, parameters).clusters
    assert cluster.stability is not None
    assert cluster.stability < 0.95
    # Its stability depends on which points each subsample drops: only the seed fixes it.
    assert {run(chain, parameters).clusters[0].stability for _ in range(20)} == {cluster.stability}
    assert "UNSTABLE" in cluster.explanation.codes
    assert run(chain, parameters).quality["unstable_cluster_count"] == 1


# ------------------------------------------------------------------------------- safety


def test_a_run_can_never_ask_for_a_response() -> None:
    points, _ = campaigns(1)
    result = run(points)
    assert result.triggers_response is False
    with pytest.raises(ValidationError, match="never triggers"):
        ClusteringRun.model_validate({**result.model_dump(), "triggers_response": True})
    assert not {"decision", "action", "response", "severity", "known_threat"} & set(
        ClusteringRun.model_fields
    )


def test_runs_round_trip_through_json() -> None:
    points, _ = campaigns(6)
    result = run(points)
    assert ClusteringRun.model_validate_json(result.model_dump_json()) == result


def test_parameters_follow_the_settings() -> None:
    settings = ClusteringSettings(
        _env_file=None,
        cluster_eps=0.8,
        cluster_min_samples=4,
        cluster_min_anomaly_score=0.5,
        cluster_stability_rounds=3,
        cluster_seed=7,
    )
    parameters = ClusteringParameters.from_settings(settings)
    assert (parameters.eps, parameters.min_samples, parameters.min_anomaly_score) == (0.8, 4, 0.5)
    assert (parameters.stability_rounds, parameters.seed) == (3, 7)
    assert (
        ClusteringParameters.from_settings(ClusteringSettings(_env_file=None))
        == ClusteringParameters()
    )


@pytest.mark.parametrize(
    "change",
    [
        {"eps": 0},
        {"eps": math.nan},
        {"min_samples": 1},
        {"algorithm": "kmeans"},
        {"metric": "cosine"},
        {"feature_set": "raw"},
        {"stability_fraction": 1.0},
        {"min_anomaly_score": 1.5},
    ],
)
def test_invalid_parameters_are_refused(change: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ClusteringParameters.model_validate({**PARAMETERS.model_dump(), **change})


def test_extreme_values_stay_finite() -> None:
    rng = random.Random(3)
    huge = [
        point(
            "huge", index, {**exfiltration(rng), "bytes_sent_5m": 9e18}, host=f"h{index}", rng=rng
        )
        for index in range(5)
    ]
    result = run(huge)
    assert all(math.isfinite(value) for c in result.clusters for value in c.centroid.values())
