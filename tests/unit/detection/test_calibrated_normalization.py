"""``validation-quantile-v1``: the Isolation Forest score is 0.5 at the validation quantile."""

import pytest
from pydantic import ValidationError

from packages.detection.errors import InvalidScoreError
from packages.detection.normalization import ScoreNormalization
from tests.unit.detection.samples import WEEK_PLAN, hourly


def test_validation_quantile_scores_one_half_and_stays_monotonic() -> None:
    raw = [-(0.40 + 0.002 * i) for i in range(101)]  # measures 0.40 ... 0.60
    mapping = ScoreNormalization.calibrated(raw, quantile=0.99)
    assert mapping.reference == pytest.approx(0.598)
    assert mapping.normalize(-0.598) == pytest.approx(0.5)
    scores = [mapping.normalize(-m / 100) for m in range(0, 101)]
    assert scores == sorted(scores)
    assert scores[0] == 0
    assert scores[-1] == 1
    # A strong outlier now reaches the fusion "high" score (0.7) instead of ~0.7 raw.
    assert mapping.normalize(-0.72) > 0.64


def test_uncalibrated_artifacts_keep_their_meaning() -> None:
    legacy = ScoreNormalization.model_validate(
        {"version": "negative-score-samples-v1", "raw_method": "score_samples"}
    )
    assert legacy.normalize(-0.63) == pytest.approx(0.63)


@pytest.mark.parametrize(
    "fields",
    [
        {"version": "validation-quantile-v1"},
        {"version": "negative-score-samples-v1", "quantile": 0.99, "reference": 0.5},
    ],
)
def test_calibration_fields_match_the_version(fields: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        ScoreNormalization.model_validate(fields)


def test_invalid_input_is_refused() -> None:
    with pytest.raises(ValueError, match="finite validation scores"):
        ScoreNormalization.calibrated([])
    mapping = ScoreNormalization.calibrated([-0.5, -0.6])
    with pytest.raises(InvalidScoreError):
        mapping.normalize(float("nan"))


def test_training_calibrates_on_validation_by_default() -> None:
    from ml.training.isolation_forest import train

    result = train(hourly(), plan=WEEK_PLAN, model_version="cal-v1")
    normalization = result.model.metadata.normalization
    assert normalization.version == "validation-quantile-v1"
    assert normalization.quantile == 0.99
    legacy = train(hourly(), plan=WEEK_PLAN, model_version="cal-v0", calibration_quantile=None)
    assert legacy.model.metadata.normalization.version == "negative-score-samples-v1"
