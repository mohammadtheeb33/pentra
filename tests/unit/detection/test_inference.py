"""Score direction, range, real outliers, canonical input and observability."""

import math
from unittest.mock import patch

import pytest

from apps.detector.metrics import DetectorMetrics
from apps.detector.runtime import RuntimeDetector
from ml.training.isolation_forest import TrainingResult
from packages.detection.artifacts import serialize_model
from packages.detection.errors import InvalidFeatureError, InvalidScoreError
from packages.detection.normalization import ScoreNormalization
from packages.features import FEATURE_VECTOR_EVENT_TYPE, EventFeatureVector, FeatureVectorError
from tests.unit.detection.samples import dataset, sample
from tests.unit.features.timeline import login
from tests.unit.log_capture import JsonLogCapture


@pytest.mark.parametrize(
    ("raw", "expected"),
    [(0, 0), (-1, 1), (-0.2, 0.2), (-0.8, 0.8), (10, 0), (-10, 1), (1e308, 0), (-1e308, 1)],
)
def test_normalization_direction_and_clipping(raw: float, expected: float) -> None:
    assert ScoreNormalization().normalize(raw) == expected


@pytest.mark.parametrize("raw", [float("nan"), float("inf"), float("-inf")])
def test_nonfinite_scores_fail(raw: float) -> None:
    with pytest.raises(InvalidScoreError):
        ScoreNormalization().normalize(raw)


def test_every_score_is_finite_bounded_and_deterministic(trained: TrainingResult) -> None:
    vectors = [r.to_vector() for r in [*dataset(), sample(200, attack=True)]]
    scores = trained.model.score_many(vectors)
    assert scores == trained.model.score_many(vectors)
    assert all(math.isfinite(s.raw_score) and 0 <= s.anomaly_score <= 1 for s in scores)
    assert scores[-1].anomaly_score > sum(s.anomaly_score for s in scores[:90]) / 90
    assert scores[-1].raw_score < sum(s.raw_score for s in scores[:90]) / 90


def test_runtime_preserves_ids_and_canonical_feature_contract(trained: TrainingResult) -> None:
    detector = RuntimeDetector(trained.model)
    vector = sample(1)
    first, second = detector.detect(vector), detector.detect(vector)
    assert first.feature_vector_id == vector.id
    assert first.event_id == vector.event_id
    assert first.host_id == vector.host_id
    assert first.feature_schema_version == "1.0"
    assert first.model_version == "test-v1"
    assert first.model_name == "isolation_forest"
    assert first.raw_score == second.raw_score
    assert first.anomaly_score == second.anomaly_score
    assert first.id == second.id
    assert first.inference_timestamp.tzinfo is not None
    with pytest.raises(InvalidFeatureError):
        detector.detect(login())  # type: ignore[arg-type]  # Raw security events are refused.


async def test_runtime_loads_once_for_many_inferences(trained: TrainingResult) -> None:
    class Store:
        reads = 0

        async def read(self, model_version: str) -> bytes:
            self.reads += 1
            return serialize_model(trained.model)

        async def write(self, model_version: str, data: bytes) -> None:
            raise AssertionError("read only")

    store = Store()
    runtime = await RuntimeDetector.load(store, "test-v1")
    for i in range(10):
        runtime.detect(sample(i))
    assert store.reads == 1


def test_metrics_and_logs_have_ids_without_sensitive_features(
    trained: TrainingResult, json_logs: JsonLogCapture
) -> None:
    metrics = DetectorMetrics()
    runtime = RuntimeDetector(trained.model, metrics=metrics)
    result = runtime.detect(sample(1))
    assert (
        metrics.registry.get_sample_value("adis_detector_inferences_total", {"outcome": "scored"})
        == 1
    )
    assert metrics.registry.get_sample_value("adis_detector_anomaly_score_count") == 1
    [logged] = json_logs.with_message("feature vector scored")
    assert logged["feature_vector_id"] == str(result.feature_vector_id)
    assert logged["event_id"] == str(result.event_id)
    assert "bytes_sent_5m" not in json_logs.text


def test_envelope_time_must_match_vector_time() -> None:
    record = sample(1)
    envelope = record.to_envelope(producer="test", trace_id="a" * 32)
    assert envelope.event_type == FEATURE_VECTOR_EVENT_TYPE
    wrong = envelope.model_copy(update={"timestamp": sample(2).window_end})
    with pytest.raises(FeatureVectorError, match="disagrees"):
        EventFeatureVector.from_envelope(wrong)


def test_model_failure_is_explicit_and_never_a_default_prediction(trained: TrainingResult) -> None:
    with (
        patch.object(trained.model._single_row, "score", side_effect=RuntimeError("sensitive")),
        pytest.raises(InvalidScoreError) as caught,
    ):
        trained.model.score(sample(1).to_vector())
    assert "sensitive" not in str(caught.value)


def test_batch_model_failure_is_also_explicit(trained: TrainingResult) -> None:
    with (
        patch.object(
            trained.model._estimator, "score_samples", side_effect=RuntimeError("sensitive")
        ),
        pytest.raises(InvalidScoreError) as caught,
    ):
        trained.model.score_many([sample(1).to_vector(), sample(2).to_vector()])
    assert "sensitive" not in str(caught.value)


def test_a_model_without_the_fast_path_is_still_served(trained: TrainingResult) -> None:
    """The single-row optimization never makes a valid model unloadable."""
    from packages.detection.model import IsolationForestModel

    with patch("packages.detection.model.SingleRowForest", side_effect=RuntimeError("no")):
        model = IsolationForestModel(trained.model._estimator, trained.model.metadata)
    assert model._single_row is None
    vector = sample(1).to_vector()
    assert model.score(vector) == trained.model.score(vector)
