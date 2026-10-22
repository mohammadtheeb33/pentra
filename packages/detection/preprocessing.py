"""One deterministic numeric transformation for training and online inference."""

import math
from collections.abc import Sequence
from typing import Literal

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, ValidationError

from packages.detection.errors import InvalidFeatureError, SchemaMismatchError
from packages.features import (
    FEATURE_SET_VERSION,
    SUPPORTED_FEATURE_SCHEMA_VERSIONS,
    EventFeatureVector,
    FeatureVector,
    feature_catalog,
    feature_names,
    vector_type,
)

_CYCLIC_COLUMNS = ("hour_of_day_sin", "hour_of_day_cos", "day_of_week_sin", "day_of_week_cos")


def windowed_feature_names(version: str) -> tuple[str, ...]:
    """The windowed (non-calendar) features of ``version``, in catalog order."""
    return tuple(spec.name for spec in feature_catalog(version) if spec.aggregation_window)


def matrix_feature_names(version: str) -> tuple[str, ...]:
    """Model input columns: the windowed features, then the calendar's sine/cosine pairs."""
    return (*windowed_feature_names(version), *_CYCLIC_COLUMNS)


MATRIX_FEATURE_NAMES = matrix_feature_names(FEATURE_SET_VERSION)
"""Model input columns of feature set 1.0 (the default)."""
FEATURE_NAMES = feature_names(FEATURE_SET_VERSION)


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

    @classmethod
    def for_version(cls, version: str) -> "PreprocessingMetadata":
        """The metadata of a model trained on feature set ``version``."""
        if version not in SUPPORTED_FEATURE_SCHEMA_VERSIONS:
            raise SchemaMismatchError("unsupported feature schema")
        return cls(
            feature_schema_version=version,
            feature_names=feature_names(version),
            matrix_feature_names=matrix_feature_names(version),
        )

    def validate_compatibility(self) -> None:
        """Reject changes in names, order or version; never silently reorder an artifact."""
        if (
            self.feature_schema_version not in SUPPORTED_FEATURE_SCHEMA_VERSIONS
            or self.feature_names != feature_names(self.feature_schema_version)
            or self.matrix_feature_names != matrix_feature_names(self.feature_schema_version)
        ):
            raise SchemaMismatchError("unsupported feature schema or feature order")


def validate_record(record: EventFeatureVector) -> EventFeatureVector:
    """Revalidate even model_copy/model_construct objects and mutable feature dictionaries."""
    if not isinstance(record, EventFeatureVector):
        raise InvalidFeatureError("expected EventFeatureVector")
    if record.feature_schema_version not in SUPPORTED_FEATURE_SCHEMA_VERSIONS:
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
        self._windowed = windowed_feature_names(metadata.feature_schema_version)
        self._type = vector_type(metadata.feature_schema_version)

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
                checked = self._type.model_validate(vector.model_dump(warnings=False))
                named = checked.feature_values()
                values = [float(named[name]) for name in self._windowed]
                hour, day = float(named["hour_of_day"]), float(named["day_of_week"])
            except (ValidationError, ValueError, TypeError, OverflowError):
                raise InvalidFeatureError("invalid or missing numeric feature") from None
            if any(
                not math.isfinite(value) or abs(value) > float(np.finfo(np.float32).max)
                for value in (*values, hour, day)
            ):
                raise InvalidFeatureError("feature is non-finite or exceeds float32 range")
            rows.append(
                [
                    *values,
                    math.sin(2 * math.pi * hour / 24),
                    math.cos(2 * math.pi * hour / 24),
                    math.sin(2 * math.pi * day / 7),
                    math.cos(2 * math.pi * day / 7),
                ]
            )
        return np.asarray(rows, dtype=np.float32)
