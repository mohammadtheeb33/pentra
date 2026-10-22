"""Input validation, deterministic ordering, numeric safety and schema compatibility."""

import math

import numpy as np
import pytest
from pydantic import ValidationError

from packages.detection.errors import InvalidFeatureError, SchemaMismatchError
from packages.detection.preprocessing import (
    FeaturePreprocessor,
    PreprocessingMetadata,
    validate_record,
)
from packages.features import FEATURE_NAMES, EventFeatureVector, FeatureVector
from tests.unit.detection.samples import sample


def test_input_order_is_catalog_order_independent_of_dictionary_order() -> None:
    record = sample(1)
    reverse = record.model_copy(update={"features": dict(reversed(list(record.features.items())))})
    processor = FeaturePreprocessor(PreprocessingMetadata())
    np.testing.assert_array_equal(
        processor.transform([record.to_vector()]), processor.transform([reverse.to_vector()])
    )
    row = processor.transform([record.to_vector()])[0]
    np.testing.assert_array_equal(row[:12], record.to_vector().as_array()[:12])
    assert row.dtype == np.float32
    assert row.shape == (16,)
    assert PreprocessingMetadata().feature_names == FEATURE_NAMES


@pytest.mark.parametrize(
    "value",
    ["1", True, None, "sensitive-string", float("nan"), float("inf"), float("-inf"), -1, 1.5],
)
def test_invalid_values_are_rejected_by_existing_record_and_detector_boundary(
    value: object,
) -> None:
    document = sample(1).model_dump()
    document["features"]["failed_logins_1m"] = value
    with pytest.raises(ValidationError):
        EventFeatureVector.model_validate(document)
    copied = sample(1).model_copy(update={"features": document["features"]})
    with pytest.raises(InvalidFeatureError):
        validate_record(copied)


@pytest.mark.parametrize("feature", FEATURE_NAMES)
def test_every_feature_is_required(feature: str) -> None:
    vector = sample(1).to_vector().model_dump()
    del vector[feature]
    bypassed = FeatureVector.model_construct(**vector)
    with pytest.raises(InvalidFeatureError, match="missing"):
        FeaturePreprocessor(PreprocessingMetadata()).transform([bypassed])


def test_unknown_keys_cannot_override_observation_metadata() -> None:
    document = sample(1).model_dump()
    document["features"]["known_at"] = 123
    with pytest.raises(ValidationError):
        EventFeatureVector.model_validate(document)


@pytest.mark.parametrize(
    "overrides",
    [
        {"feature_schema_version": "2.0"},
        {"feature_names": tuple(reversed(FEATURE_NAMES))},
        {"matrix_feature_names": ("wrong",)},
    ],
)
def test_incompatible_artifact_preprocessing_is_rejected(overrides: dict[str, object]) -> None:
    metadata = PreprocessingMetadata.model_validate(
        {**PreprocessingMetadata().model_dump(), **overrides}
    )
    with pytest.raises(SchemaMismatchError):
        FeaturePreprocessor(metadata)


def test_incompatible_vector_schema_is_rejected() -> None:
    with pytest.raises(SchemaMismatchError):
        validate_record(sample(1).model_copy(update={"feature_schema_version": "9.0"}))
    with pytest.raises(InvalidFeatureError):  # set 2.0 declared, the features of 1.0
        validate_record(sample(1).model_copy(update={"feature_schema_version": "2.0"}))
    with pytest.raises(SchemaMismatchError):
        FeaturePreprocessor(PreprocessingMetadata()).transform(
            [sample(1).to_vector().model_copy(update={"feature_set_version": "2.0"})]
        )


@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf"), 10**400, 10**40])
def test_nonfinite_and_unrepresentable_numeric_features_fail(value: float | int) -> None:
    vector = sample(1).to_vector().model_copy(update={"event_rate": value})
    with pytest.raises(InvalidFeatureError):
        FeaturePreprocessor(PreprocessingMetadata()).transform([vector])


def test_empty_batch_fails_and_zero_activity_is_valid() -> None:
    processor = FeaturePreprocessor(PreprocessingMetadata())
    with pytest.raises(InvalidFeatureError, match="empty"):
        processor.transform([])
    vector = sample(1).to_vector().model_copy(update=dict.fromkeys(FEATURE_NAMES, 0))
    assert np.isfinite(processor.transform([vector])).all()


def test_calendar_encoding_keeps_midnight_adjacent() -> None:
    processor = FeaturePreprocessor(PreprocessingMetadata())
    vectors = [
        sample(1).to_vector().model_copy(update={"hour_of_day": hour}) for hour in (0, 23, 12)
    ]
    encoded = processor.transform(vectors)[:, 12:14]
    assert math.dist(encoded[0], encoded[1]) < math.dist(encoded[0], encoded[2])
