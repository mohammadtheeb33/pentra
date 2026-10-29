"""The inference-only Isolation Forest and its immutable artifact metadata."""

import logging
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Annotated, Final, Literal

import numpy as np
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sklearn.ensemble import IsolationForest
from sklearn.utils.validation import check_is_fitted

from packages.detection.errors import ArtifactCorruptError, InvalidScoreError
from packages.detection.normalization import ScoreNormalization
from packages.detection.preprocessing import FeaturePreprocessor, PreprocessingMetadata
from packages.detection.single_row import SingleRowForest
from packages.events.canonical.v1 import UtcDatetime
from packages.features import FeatureVector

logger = logging.getLogger(__name__)

MODEL_NAME: Final = "isolation_forest"
ModelVersion = Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")]


class ForestParameters(BaseModel):
    """Explicit reproducible defaults; all sklearn hyperparameters used by ADIS."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    n_estimators: Annotated[int, Field(ge=1, le=2000)] = 100
    contamination: Literal["auto"] | Annotated[float, Field(gt=0, le=0.5)] = "auto"
    max_samples: (
        Literal["auto"] | Annotated[int, Field(ge=2)] | Annotated[float, Field(gt=0, le=1)]
    ) = "auto"
    max_features: Annotated[int, Field(ge=1)] | Annotated[float, Field(gt=0, le=1)] = 1.0
    bootstrap: bool = False
    random_state: Annotated[int, Field(ge=0, le=2**32 - 1)] = 42
    n_jobs: Literal[1] = 1

    @field_validator("contamination", "max_samples", "max_features", mode="before")
    @classmethod
    def _no_booleans(cls, value: object) -> object:
        if isinstance(value, bool):
            raise ValueError("numeric parameters must not be boolean")
        return value


class TrainingProvenance(BaseModel):
    """Training-only data fingerprint and the explicit chronological split boundaries."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    since: UtcDatetime
    train_until: UtcDatetime
    validation_until: UtcDatetime
    test_until: UtcDatetime
    embargo_seconds: Annotated[float, Field(ge=300, allow_inf_nan=False)]
    training_count: Annotated[int, Field(ge=2)]
    validation_count: Annotated[int, Field(ge=1)]
    test_count: Annotated[int, Field(ge=1)]
    purged_count: Annotated[int, Field(ge=0)]
    training_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    # Recorded since ADIS-P2-006; artifacts trained earlier were never checked.
    require_calendar_coverage: bool = False
    training_weekdays: Annotated[int, Field(ge=1, le=7)] | None = None
    training_hours: Annotated[int, Field(ge=1, le=24)] | None = None


class ModelMetadata(BaseModel):
    """Everything needed to validate and reproduce the model's input and score contracts."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    artifact_format_version: Literal[1] = 1
    model_name: Literal["isolation_forest"] = MODEL_NAME
    model_version: ModelVersion
    trained_at: UtcDatetime
    preprocessing: PreprocessingMetadata
    normalization: ScoreNormalization
    parameters: ForestParameters
    anomaly_threshold: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
    provenance: TrainingProvenance
    python_version: str
    sklearn_version: str
    numpy_version: str
    scipy_version: str
    skops_version: str


@dataclass(frozen=True, slots=True)
class ModelScore:
    """Raw sklearn score and normalized ADIS anomaly measure for one vector."""

    raw_score: float
    anomaly_score: float


def _fast_path(
    estimator: IsolationForest, probe: np.ndarray, expected: np.ndarray
) -> SingleRowForest | None:
    """The single-row scorer, or ``None`` (sklearn's path) if it cannot match sklearn.

    The fast path is an optimization only: a model sklearn can score is never refused
    because the optimization cannot be built for it.
    """
    try:
        fast = SingleRowForest(estimator)
        if np.allclose(fast.score(probe), expected, rtol=1e-14, atol=1e-15):
            return fast
    except Exception:  # any failure means "use the reference path"
        logger.warning(
            "single-row Isolation Forest path unavailable; using sklearn",
            extra={"action": "isolation_forest_fast_path_disabled"},
        )
        return None
    logger.warning(
        "single-row Isolation Forest path disagrees with sklearn; using sklearn",
        extra={"action": "isolation_forest_fast_path_disabled"},
    )
    return None


class IsolationForestModel:
    """A fitted model held once by its service owner; exposes inference, never fitting."""

    def __init__(self, estimator: IsolationForest, metadata: ModelMetadata) -> None:
        self.metadata = metadata
        self._preprocessor = FeaturePreprocessor(metadata.preprocessing)
        self._estimator = estimator
        try:
            if type(estimator) is not IsolationForest:
                raise ValueError("unexpected estimator type")
            check_is_fitted(estimator)
            if estimator.n_features_in_ != len(metadata.preprocessing.matrix_feature_names):
                raise ValueError("unexpected input dimensions")
            if len(estimator.estimators_) != metadata.parameters.n_estimators:
                raise ValueError("unexpected tree count")
            if any(
                type(estimator.get_params()[k]) is not type(v) or estimator.get_params()[k] != v
                for k, v in metadata.parameters.model_dump().items()
            ):
                raise ValueError("parameters disagree with metadata")
            probe = np.zeros((1, estimator.n_features_in_), dtype=np.float32)
            raw = estimator.score_samples(probe)
            if raw.shape != (1,) or not np.isfinite(raw).all():
                raise ValueError("invalid estimator output")
        except Exception:
            raise ArtifactCorruptError("invalid fitted Isolation Forest or metadata") from None
        self._single_row = _fast_path(estimator, probe, raw)

    def score(self, vector: FeatureVector) -> ModelScore:
        """Score a canonical vector with the exact preprocessing used during training."""
        return self.score_many([vector])[0]

    def score_many(self, vectors: Sequence[FeatureVector]) -> tuple[ModelScore, ...]:
        """Score a nonempty batch deterministically, without updating the estimator."""
        matrix = self._preprocessor.transform(vectors)
        try:
            raw = (
                self._single_row.score(matrix)
                if len(vectors) == 1 and self._single_row is not None
                else self._estimator.score_samples(matrix)
            )
        except Exception:
            raise InvalidScoreError("Isolation Forest inference failed") from None
        if raw.shape != (len(vectors),):
            raise InvalidScoreError("model returned an unexpected score shape")
        return tuple(
            ModelScore(float(v), self.metadata.normalization.normalize(float(v))) for v in raw
        )
