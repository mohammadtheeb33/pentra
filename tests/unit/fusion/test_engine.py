"""Formula, bounds, availability, strict numeric validation and versioning."""

import itertools
import random
from uuid import uuid4

import pytest
from pydantic import ValidationError

from packages.fusion.contracts import Contribution, contribution
from packages.fusion.engine import fuse
from packages.fusion.errors import DetectorUnavailableError, InvalidDetectorResultError
from packages.fusion.policy import DETECTORS, DetectorName
from tests.unit.detection.samples import sample
from tests.unit.fusion.helpers import policy, results, signals, version


def absent() -> Contribution:
    """An absent detector is not a zero-valued score."""
    return Contribution(
        score=None, missing_reason="not_loaded", model=None, result_id=None, result=None
    )


def test_default_formula_and_traceability() -> None:
    output = fuse(sample(1), signals(), policy())
    assert output.final_anomaly_score == pytest.approx(0.4 * 0.2 + 0.4 * 0.6 + 0.2 * 0.9)
    assert output.effective_weights == policy().weights
    assert output.model_versions["isolation_forest"] is not None
    assert output.model_versions["autoencoder"] is not None
    assert output.model_versions["statistical"] is not None
    assert output.model_versions["isolation_forest"].version == "if-v1"
    assert output.model_versions["autoencoder"].version == "ae-v1"
    assert output.model_versions["statistical"].baseline_fingerprint == "b" * 64
    assert output.fusion_version == policy().version
    assert not output.degraded
    assert output.reason_codes == ("HIGH_STATISTICAL_DEVIATION",)


@pytest.mark.parametrize("seed", range(15))
def test_random_weighted_means_are_bounded(seed: int) -> None:
    rng = random.Random(seed)
    weights = [rng.random() for _ in range(3)]
    total = sum(weights)
    selected = policy(
        fusion_if_weight=weights[0] / total,
        fusion_ae_weight=weights[1] / total,
        fusion_stat_weight=weights[2] / total,
    )
    for scores in [(0.0, 0.0, 0.0), (1.0, 1.0, 1.0), tuple(rng.random() for _ in range(3))]:
        output = fuse(sample(1), signals((scores[0], scores[1], scores[2])), selected)
        assert 0 <= output.final_anomaly_score <= 1
        assert output.final_anomaly_score == pytest.approx(
            sum(w * s for w, s in zip(weights, scores, strict=True)) / total
        )


@pytest.mark.parametrize(
    "changes",
    [
        {"fusion_if_weight": -0.1},
        {"fusion_if_weight": 0.5},
        {"fusion_ae_weight": float("nan")},
        {"fusion_stat_weight": float("inf")},
        {"fusion_if_weight": True},
        {"fusion_if_weight": 0, "fusion_ae_weight": 0, "fusion_stat_weight": 0},
        {"fusion_mode": "guess"},
        {"fusion_high_score": 0},
    ],
)
def test_invalid_central_configuration_fails(changes: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        policy(**changes)


def test_weight_tolerance_and_policy_identity() -> None:
    assert policy(fusion_if_weight=0.4000000001)
    original = policy()
    for changed in (
        policy(fusion_mode="degraded"),
        policy(fusion_high_score=0.8),
        policy(fusion_policy_revision="v2"),
        policy(fusion_if_weight=0.5, fusion_ae_weight=0.3),
    ):
        assert changed.version != original.version
    assert original.version == policy().version


def test_high_agreement_and_disagreement() -> None:
    agreed = fuse(sample(1), signals((0.9, 0.9, 0.9)), policy())
    assert agreed.final_anomaly_score == pytest.approx(0.9)
    assert len(agreed.reason_codes) == 4
    assert "MULTI_MODEL_AGREEMENT" in agreed.reason_codes
    mixed = fuse(sample(1), signals((1.0, 0.0, 0.0)), policy())
    assert mixed.final_anomaly_score == 0.4
    assert mixed.reason_codes == ("HIGH_IF_SCORE",)


@pytest.mark.parametrize(
    "missing", [combo for n in (1, 2, 3) for combo in itertools.combinations(DETECTORS, n)]
)
def test_strict_and_degraded_all_missing_combinations(missing: tuple[DetectorName, ...]) -> None:
    values = signals()
    for name in missing:
        values[name] = absent()
    with pytest.raises(DetectorUnavailableError):
        fuse(sample(1), values, policy())
    if len(missing) == 3:
        with pytest.raises(DetectorUnavailableError):
            fuse(sample(1), values, policy(fusion_mode="degraded"))
        return
    output = fuse(sample(1), values, policy(fusion_mode="degraded"))
    assert output.degraded
    assert output.missing_detectors == missing
    assert sum(output.effective_weights.values()) == pytest.approx(1)
    assert all(output.effective_weights[name] == 0 for name in missing)
    assert "DEGRADED_MODEL_SET" in output.reason_codes
    if missing == ("autoencoder",):
        assert output.effective_weights["isolation_forest"] == pytest.approx(2 / 3)
        assert output.final_anomaly_score == pytest.approx((0.4 * 0.2 + 0.2 * 0.9) / 0.6)


def test_zero_weight_cannot_supply_availability_or_agreement() -> None:
    selected = policy(
        fusion_if_weight=1.0, fusion_ae_weight=0.0, fusion_stat_weight=0.0, fusion_mode="degraded"
    )
    values = signals((0.1, 1.0, 1.0))
    assert fuse(sample(1), values, selected).reason_codes == ()
    values["isolation_forest"] = absent()
    with pytest.raises(DetectorUnavailableError):
        fuse(sample(1), values, selected)


@pytest.mark.parametrize("name", DETECTORS)
@pytest.mark.parametrize("value", [float("nan"), float("inf"), -0.01, 1.01, True, "0.5", None])
def test_invalid_upstream_score_is_rejected(name: DetectorName, value: object) -> None:
    result = results()[name]
    field = {
        "isolation_forest": "anomaly_score",
        "autoencoder": "autoencoder_anomaly_score",
        "statistical": "statistical_anomaly_score",
    }[name]
    broken = result.model_copy(update={field: value})
    with pytest.raises(InvalidDetectorResultError):
        contribution(name, broken, sample(1), expected_version=version(result))


@pytest.mark.parametrize(
    "change",
    [
        {"host_id": "other-host"},
        {"feature_vector_id": uuid4()},
        {"event_id": uuid4()},
        {"feature_schema_version": "future"},
        {"model_version": "different"},
    ],
)
def test_wrong_lineage_or_model_version_fails(change: dict[str, object]) -> None:
    result = results()["isolation_forest"].model_copy(update=change)
    with pytest.raises(InvalidDetectorResultError):
        contribution("isolation_forest", result, sample(1), expected_version="if-v1")


def test_statistical_warmup_is_missing_and_preserves_evidence() -> None:
    result = results(warmup=True)["statistical"]
    adapted = contribution("statistical", result, sample(1), expected_version=version(result))
    assert adapted.score is None
    assert adapted.missing_reason == "insufficient_history"
    assert adapted.result is not None
    assert adapted.result["insufficient_history"] is True
    values = signals()
    values["statistical"] = adapted
    output = fuse(sample(1), values, policy(fusion_mode="degraded"))
    assert output.stat_score is None
    assert output.final_anomaly_score == pytest.approx(0.4)


def test_fusion_input_bypasses_do_not_hide_invalid_values() -> None:
    values = signals()
    values["autoencoder"] = values["autoencoder"].model_copy(update={"score": float("nan")})
    with pytest.raises(InvalidDetectorResultError):
        fuse(sample(1), values, policy())
