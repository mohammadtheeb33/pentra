"""Training-fitted log/standard scaling over the existing canonical numeric encoding."""

import math
from collections.abc import Sequence
from typing import Annotated, Literal, Self

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.detection.errors import InvalidFeatureError, SchemaMismatchError
from packages.detection.preprocessing import (
    MATRIX_FEATURE_NAMES,
    MODEL_FEATURE_SETS,
    FeaturePreprocessor,
    ModelInput,
    PreprocessingMetadata,
    matrix_feature_names,
    model_feature_names,
    windowed_feature_names,
)
from packages.features import FEATURE_NAMES, FEATURE_SET_VERSION
from packages.features.window_record import EntityWindowVector

PREPROCESSING_VERSION = "autoencoder-1.0"


def log_indices(version: str) -> tuple[int, ...]:
    """Matrix columns encoded with ``log1p``: the windowed features of ``version``."""
    return tuple(range(len(windowed_feature_names(version))))


LOG_INDICES = log_indices(FEATURE_SET_VERSION)
"""``log1p`` columns of feature set 1.0 (the default)."""
Finite = Annotated[float, Field(allow_inf_nan=False)]


class ScalerMetadata(BaseModel):
    """Persisted training-only statistics, input ordering and deterministic encoding."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True, strict=True)
    preprocessing_version: Literal["autoencoder-1.0"] = "autoencoder-1.0"
    feature_schema_version: str = FEATURE_SET_VERSION
    feature_names: tuple[str, ...] = FEATURE_NAMES
    matrix_feature_names: tuple[str, ...] = MATRIX_FEATURE_NAMES
    encoding: Literal["log1p-windowed-cyclic-standard"] = "log1p-windowed-cyclic-standard"
    missing_value_strategy: Literal["reject"] = "reject"
    dtype: Literal["float32"] = "float32"
    means: tuple[Finite, ...]
    stddevs: tuple[Annotated[float, Field(ge=0, allow_inf_nan=False)], ...]
    scale_floor: Annotated[float, Field(ge=1e-6, le=1, allow_inf_nan=False)]
    fitted_count: Annotated[int, Field(ge=2)]

    @model_validator(mode="after")
    def _dimensions(self) -> Self:
        if len(self.means) != len(self.matrix_feature_names) or len(self.stddevs) != len(
            self.matrix_feature_names
        ):
            raise ValueError("scaler statistics must match the encoded feature count")
        log_max = math.log1p(float(np.finfo(np.float32).max))
        logged = (
            set(log_indices(self.feature_schema_version))
            if self.feature_schema_version in MODEL_FEATURE_SETS
            else set(LOG_INDICES)
        )
        for index, (mean, stddev) in enumerate(zip(self.means, self.stddevs, strict=True)):
            bound = log_max if index in logged else 1.0
            if abs(mean) > bound + 1e-6 or stddev > bound + 1e-6 or (index in logged and mean < 0):
                raise ValueError("scaler statistics exceed the encoded feature range")
        return self

    def validate_compatibility(self) -> None:
        """Reject unknown schemas/order instead of silently rearranging learned inputs."""
        version = self.feature_schema_version
        if (
            version not in MODEL_FEATURE_SETS
            or self.feature_names != model_feature_names(version)
            or self.matrix_feature_names != matrix_feature_names(version)
        ):
            raise SchemaMismatchError("unsupported Autoencoder feature schema or ordering")


def _version(vector: ModelInput) -> str:
    if isinstance(vector, EntityWindowVector):
        return vector.feature_schema_version
    return vector.feature_set_version


def encoded_features(
    vectors: Sequence[ModelInput], *, version: str = FEATURE_SET_VERSION
) -> NDArray[np.float64]:
    """Reuse strict canonical/calendar encoding, then log1p nonnegative window features."""
    metadata = PreprocessingMetadata.for_version(version)
    matrix = FeaturePreprocessor(metadata).transform(vectors).astype(np.float64)
    columns = list(log_indices(version))
    matrix[:, columns] = np.log1p(matrix[:, columns])
    return matrix


class AEPreprocessor:
    """Immutable fitted transform; inference never estimates or updates statistics."""

    def __init__(self, metadata: ScalerMetadata) -> None:
        self.metadata = ScalerMetadata.model_validate(metadata.model_dump())
        self.metadata.validate_compatibility()

    @classmethod
    def fit(cls, training: Sequence[ModelInput], *, scale_floor: float = 0.1) -> Self:
        """Fit population mean/stddev on explicitly selected normal training vectors only."""
        if len(training) < 2:
            raise ValueError("scaler needs at least two normal training vectors")
        versions = {_version(vector) for vector in training}
        if len(versions) != 1:
            raise ValueError("training vectors must share one feature set")
        version = versions.pop()
        matrix = encoded_features(training, version=version)
        return cls(
            ScalerMetadata(
                feature_schema_version=version,
                feature_names=model_feature_names(version),
                matrix_feature_names=matrix_feature_names(version),
                means=tuple(float(value) for value in matrix.mean(axis=0)),
                stddevs=tuple(float(value) for value in matrix.std(axis=0)),
                scale_floor=scale_floor,
                fitted_count=len(training),
            )
        )

    def transform(self, vectors: Sequence[ModelInput]) -> NDArray[np.float32]:
        """Apply the persisted transform without clipping away out-of-distribution values."""
        matrix = encoded_features(vectors, version=self.metadata.feature_schema_version)
        means = np.asarray(self.metadata.means, dtype=np.float64)
        scales = np.maximum(self.metadata.stddevs, self.metadata.scale_floor)
        scaled = (matrix - means) / scales
        if not np.isfinite(scaled).all() or np.any(np.abs(scaled) > np.finfo(np.float32).max):
            raise InvalidFeatureError("Autoencoder preprocessing produced invalid values")
        return scaled.astype(np.float32)
