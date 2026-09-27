"""One deterministic numeric transformation for training and online inference."""

import math
from collections.abc import Sequence
from typing import Literal

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, ValidationError

from packages.detection.errors import InvalidFeatureError, SchemaMismatchError
from packages.features import FEATURE_NAMES, FEATURE_SET_VERSION, EventFeatureVector, FeatureVector

MATRIX_FEATURE_NAMES = (
    *FEATURE_NAMES[:-2],
    "hour_of_day_sin",
    "hour_of_day_cos",
    "day_of_week_sin",
    "day_of_week_cos",
)


class PreprocessingMetadata(BaseModel):
    """Pinned input order, output order, numeric type, encoding and missing-value policy."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    feature_schema_version: str = FEATURE_SET_VERSION
    preprocessing_version: Literal["iforest-1.0"] = "iforest-1.0"
    feature_names: tuple[str, ...] = FEATURE_NAMES
    matrix_feature_names: tuple[str, ...] = MATRIX_FEATURE_NAMES
    missing_value_strategy: Literal["reject"] = "reject"
    encoding: Literal["unscaled-counts-cyclic-calendar"] = "unscaled-counts-cyclic-calendar"
    dtype: Literal["float32"] = "float32"

    def validate_compatibility(self) -> None:
        """Reject changes in names, order or version; never silently reorder an artifact."""
        if (
            self.feature_schema_version != FEATURE_SET_VERSION
            or self.feature_names != FEATURE_NAMES
            or self.matrix_feature_names != MATRIX_FEATURE_NAMES
        ):
            raise SchemaMismatchError("unsupported feature schema or feature order")


def validate_record(record: EventFeatureVector) -> EventFeatureVector:
    """Revalidate even model_copy/model_construct objects and mutable feature dictionaries."""
    if not isinstance(record, EventFeatureVector):
        raise InvalidFeatureError("expected EventFeatureVector")
    if record.feature_schema_version != FEATURE_SET_VERSION:
        raise SchemaMismatchError("unsupported feature_schema_version")
    try:
        return EventFeatureVector.model_validate(record.model_dump(warnings=False))
    except (ValidationError, TypeError, ValueError):
        raise InvalidFeatureError("invalid event feature vector") from None


class FeaturePreprocessor:
    """Convert canonical vectors to finite float32 rows, without fitting or imputation.

    Counts and rates are unchanged apart from float32 representation. Calendar features
    become sine/cosine pairs so midnight and week boundaries remain adjacent. Labels,
    identifiers and timestamps are never model inputs. Isolation Forest needs no scaling.
    """

    def __init__(self, metadata: PreprocessingMetadata) -> None:
        metadata.validate_compatibility()
        self.metadata = metadata

    def transform(self, vectors: Sequence[FeatureVector]) -> NDArray[np.float32]:
        """Validate and transform vectors in catalog order; empty batches are errors."""
        if not vectors:
            raise InvalidFeatureError("empty feature batch")
        rows: list[list[float]] = []
        for vector in vectors:
            if not isinstance(vector, FeatureVector):
                raise InvalidFeatureError("expected canonical FeatureVector")
            if vector.feature_set_version != self.metadata.feature_schema_version:
                raise SchemaMismatchError("incompatible feature_schema_version")
            try:
                checked = FeatureVector.model_validate(vector.model_dump(warnings=False))
                values = checked.as_array()
            except (ValidationError, ValueError, TypeError, OverflowError):
                raise InvalidFeatureError("invalid or missing numeric feature") from None
            if any(
                not math.isfinite(value) or abs(value) > float(np.finfo(np.float32).max)
                for value in values
            ):
                raise InvalidFeatureError("feature is non-finite or exceeds float32 range")
            rows.append(
                [
                    *values[:-2],
                    math.sin(2 * math.pi * values[-2] / 24),
                    math.cos(2 * math.pi * values[-2] / 24),
                    math.sin(2 * math.pi * values[-1] / 7),
                    math.cos(2 * math.pi * values[-1] / 7),
                ]
            )
        return np.asarray(rows, dtype=np.float32)
