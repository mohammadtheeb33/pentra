"""Validated architecture, training, normal-data and calibration contracts."""

import math
from itertools import pairwise
from typing import Annotated, Literal, Self

import numpy as np
from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.autoencoder.preprocessing import ScalerMetadata
from packages.detection.errors import InvalidScoreError
from packages.detection.model import ModelVersion, TrainingProvenance
from packages.detection.preprocessing import MATRIX_FEATURE_NAMES
from packages.events.canonical.v1 import Identifier, UtcDatetime

Nonnegative = Annotated[float, Field(ge=0, allow_inf_nan=False)]
Positive = Annotated[float, Field(gt=0, allow_inf_nan=False)]
Width = Annotated[int, Field(ge=1, le=1024)]
NUMERICAL_FLOOR = float(np.finfo(np.float32).eps)


class AEParameters(BaseModel):
    """Explicit offline hyperparameters; CPU is the safe default."""

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)
    hidden_dims: Annotated[tuple[Width, ...], Field(min_length=1, max_length=4)] = (32, 16)
    latent_dim: Width = 4
    epochs: Annotated[int, Field(ge=1, le=1000)] = 100
    batch_size: Annotated[int, Field(ge=1, le=4096)] = 64
    learning_rate: Annotated[float, Field(gt=0, le=1, allow_inf_nan=False)] = 0.001
    weight_decay: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.0
    patience: Annotated[int, Field(ge=1, le=1000)] = 10
    min_delta: Nonnegative = 1e-5
    seed: Annotated[int, Field(ge=0, le=2**32 - 1)] = 42
    device: Annotated[str, Field(pattern=r"^(cpu|cuda(?::[0-9]+)?)$")] = "cpu"
    scale_floor: Annotated[float, Field(ge=1e-6, le=1, allow_inf_nan=False)] = 0.1
    calibration_quantile: Annotated[float, Field(ge=0.5, lt=1, allow_inf_nan=False)] = 0.99
    # Later share of the normal validation rows kept for threshold calibration only; the
    # earlier rows select the checkpoint. 0 reuses every row for both (pre-P2-011).
    calibration_fraction: Annotated[float, Field(ge=0, le=0.9, allow_inf_nan=False)] = 0.5
    min_normal_training: Annotated[int, Field(ge=2, le=100_000)] = 20
    min_normal_validation: Annotated[int, Field(ge=2, le=100_000)] = 20

    @model_validator(mode="after")
    def _architecture(self) -> Self:
        if self.latent_dim >= min(len(MATRIX_FEATURE_NAMES), self.hidden_dims[-1]):
            raise ValueError("latent dimension must be smaller than input and final hidden layer")
        if any(a <= b for a, b in pairwise(self.hidden_dims)):
            raise ValueError("encoder hidden dimensions must strictly decrease")
        dims = (len(MATRIX_FEATURE_NAMES), *self.hidden_dims, self.latent_dim)
        if 2 * sum(a * b + b for a, b in pairwise(dims)) > 2_000_000:
            raise ValueError("Autoencoder architecture exceeds the parameter budget")
        return self


class NormalDataPolicy(BaseModel):
    """Explicit ground truth or an operator-reviewed host/time cohort, never inferred labels."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    mode: Literal["labels", "reviewed_normal"]
    reason: Annotated[str, Field(min_length=1, max_length=512)]
    host_ids: Annotated[tuple[Identifier, ...], Field(max_length=100)] = ()

    @model_validator(mode="after")
    def _explicit(self) -> Self:
        if not self.reason.strip():
            raise ValueError("normal-data selection needs a documented reason")
        if self.mode == "reviewed_normal" and not self.host_ids:
            raise ValueError("reviewed-normal training needs an explicit host cohort")
        if self.mode == "labels" and self.host_ids:
            raise ValueError("labeled selection uses the supplied labels, not a host override")
        if len(set(self.host_ids)) != len(self.host_ids):
            raise ValueError("duplicate normal-cohort hosts")
        return self


class Calibration(BaseModel):
    """Normal-validation quantile threshold and monotonic bounded score mapping."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    method: Literal["normal-validation-quantile-ratio-v1"] = "normal-validation-quantile-ratio-v1"
    quantile: Annotated[float, Field(ge=0.5, lt=1, allow_inf_nan=False)]
    error_quantile: Nonnegative
    threshold: Positive
    numerical_floor: Positive
    sample_count: Annotated[int, Field(ge=2)]
    score_threshold: Annotated[float, Field(ge=0.5, le=0.5)] = 0.5

    @model_validator(mode="after")
    def _threshold(self) -> Self:
        if self.numerical_floor != NUMERICAL_FLOOR or self.threshold != max(
            self.error_quantile, self.numerical_floor
        ):
            raise ValueError("calibration threshold disagrees with its quantile and floor")
        return self

    def normalize(self, error: float) -> float:
        """Map e to e/(e+threshold); compute stably and reject non-finite errors."""
        if not math.isfinite(error) or error < 0:
            raise InvalidScoreError("invalid Autoencoder reconstruction error")
        return 0.0 if error == 0 else 1.0 / (1.0 + self.threshold / error)


class EpochLoss(BaseModel):
    """Sample-weighted MSE measured during one training and validation epoch."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    epoch: Annotated[int, Field(ge=1)]
    training_loss: Nonnegative
    validation_loss: Nonnegative


class TrainingSummary(BaseModel):
    """Selected checkpoint and actual optimization history, without tensors or raw rows."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    best_epoch: Annotated[int, Field(ge=1)]
    best_validation_loss: Nonnegative
    epochs_completed: Annotated[int, Field(ge=1, le=1000)]
    stopped_early: bool
    normal_training_count: Annotated[int, Field(ge=2)]
    normal_validation_count: Annotated[int, Field(ge=2)]
    excluded_training_count: Annotated[int, Field(ge=0)]
    normal_validation_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    labels_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")] | None
    history: Annotated[tuple[EpochLoss, ...], Field(min_length=1, max_length=1000)]
    # Normal validation rows used only for calibration, and their fingerprint; None in
    # artifacts trained before ADIS-P2-011, which calibrated on the selection rows.
    calibration_count: Annotated[int, Field(ge=2)] | None = None
    calibration_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")] | None = None

    @model_validator(mode="after")
    def _best(self) -> Self:
        if self.epochs_completed != len(self.history) or not 1 <= self.best_epoch <= len(
            self.history
        ):
            raise ValueError("training summary has inconsistent epoch counts")
        if tuple(row.epoch for row in self.history) != tuple(range(1, len(self.history) + 1)):
            raise ValueError("training history epochs must be contiguous")
        if self.best_validation_loss != self.history[
            self.best_epoch - 1
        ].validation_loss or self.best_validation_loss != min(
            row.validation_loss for row in self.history
        ):
            raise ValueError("best checkpoint loss disagrees with history")
        return self


class AEMetadata(BaseModel):
    """Complete immutable input, architecture, training and calibration manifest."""

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    artifact_format_version: Literal[1] = 1
    model_type: Literal["autoencoder"] = "autoencoder"
    model_name: ModelVersion = "autoencoder"
    model_version: ModelVersion
    trained_at: UtcDatetime
    input_dim: Annotated[int, Field(ge=1)] = len(MATRIX_FEATURE_NAMES)
    architecture_version: Literal["dense-relu-linear-v1"] = "dense-relu-linear-v1"
    loss: Literal["mean-squared-normalized-reconstruction"] = (
        "mean-squared-normalized-reconstruction"
    )
    parameters: AEParameters
    preprocessing: ScalerMetadata
    calibration: Calibration
    normal_policy: NormalDataPolicy
    provenance: TrainingProvenance
    training: TrainingSummary
    torch_version: str
    numpy_version: str
    python_version: str

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.input_dim != len(self.preprocessing.matrix_feature_names):
            raise ValueError("architecture input dimension disagrees with preprocessing")
        if (
            self.preprocessing.fitted_count != self.training.normal_training_count
            or self.provenance.training_count != self.training.normal_training_count
            or not self._calibration_consistent()
            or self.calibration.quantile != self.parameters.calibration_quantile
            or self.preprocessing.scale_floor != self.parameters.scale_floor
            or self.training.epochs_completed > self.parameters.epochs
            or self.training.normal_training_count < self.parameters.min_normal_training
            or self.training.normal_validation_count < self.parameters.min_normal_validation
            or self.training.normal_validation_count > self.provenance.validation_count
            or self.training.stopped_early
            != (self.training.epochs_completed < self.parameters.epochs)
            or (self.normal_policy.mode == "labels") != (self.training.labels_sha256 is not None)
        ):
            raise ValueError("training/scaler/calibration metadata disagree")
        return self

    def _calibration_consistent(self) -> bool:
        """Calibration used every normal validation row, or only a later strict subset."""
        training, fraction = self.training, self.parameters.calibration_fraction
        total, count = training.normal_validation_count, training.calibration_count
        if count is None:
            # Trained before ADIS-P2-011: every normal validation row selected the
            # checkpoint and calibrated it; ``calibration_fraction`` was not applied.
            return training.calibration_sha256 is None and self.calibration.sample_count == total
        if training.calibration_sha256 is None or self.calibration.sample_count != count:
            return False
        if fraction == 0:
            return (
                count == total and training.calibration_sha256 == training.normal_validation_sha256
            )
        return count < total
