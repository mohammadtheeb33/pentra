"""Dataset-native benchmarks of the ADIS detectors' algorithms (plan §2.3).

NSL-KDD and CICIDS-2017 cannot be expressed as ADIS feature vectors (no host, time or
address), so the ADIS model classes, bound to feature set 1.0, cannot read them. These
benchmarks run the same algorithms with the ADIS configuration on the datasets' own
features:

- Isolation Forest: scikit-learn ``IsolationForest`` with ``ForestParameters()`` (the
  ADIS defaults), unscaled numeric inputs plus one-hot categories, and the ADIS score
  normalization ``clip(-score_samples, 0, 1)`` and default threshold ``clip(-offset_)``;
- Autoencoder: the ADIS architecture and training rule (dense, ReLU, seeded Kaiming
  initialization, Adam, best-validation checkpoint with patience, normal-only fit,
  later-half calibration at the 0.99 quantile, score ``e / (e + threshold)``), with
  signed ``log1p`` and a fitted standardization (floor 0.1) as preprocessing.

Every statistic (vocabularies, means, deviations, thresholds) is fitted on the partition
the plan names and stored with the model, so test rows are only ever transformed.
Deviation from the ADIS defaults, decided before training for run time only: batch size
256 instead of 64.
"""

import copy
import io
import json
import math
from collections.abc import Sequence
from dataclasses import dataclass
from itertools import pairwise
from typing import Final

import numpy as np
import torch
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict
from sklearn.ensemble import IsolationForest
from torch import Tensor, nn

from ml.datasets.benchmarks.common import TabularDataset
from packages.autoencoder.metadata import NUMERICAL_FLOOR, AEParameters
from packages.detection.model import ForestParameters
from packages.detection.normalization import ScoreNormalization
from packages.fusion.policy import DETECTORS, FusionPolicy

AE_PARAMETERS: Final = AEParameters(batch_size=256)
"""ADIS Autoencoder defaults except the batch size (run time, decided before training)."""
FOREST_PARAMETERS: Final = ForestParameters()


class NativePreprocessing(BaseModel):
    """Statistics fitted on the fit partition only."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    numeric_names: tuple[str, ...]
    categorical_names: tuple[str, ...]
    vocabulary: dict[str, tuple[str, ...]]
    means: tuple[float, ...]
    stddevs: tuple[float, ...]
    scale_floor: float
    fitted_rows: int

    @classmethod
    def fit(cls, data: TabularDataset, *, scale_floor: float = 0.1) -> "NativePreprocessing":
        """Fit vocabularies on ``data``, then the Autoencoder's standardization."""
        vocabulary = {
            name: tuple(sorted(set(data.categorical[:, index].tolist())))
            for index, name in enumerate(data.categorical_names)
        }
        draft = cls(
            numeric_names=data.feature_names,
            categorical_names=data.categorical_names,
            vocabulary=vocabulary,
            means=(),
            stddevs=(),
            scale_floor=scale_floor,
            fitted_rows=len(data),
        )
        matrix = draft.encoded(data, log=True)
        return draft.model_copy(
            update={
                "means": tuple(float(v) for v in matrix.mean(axis=0)),
                "stddevs": tuple(float(v) for v in matrix.std(axis=0)),
            }
        )

    def _one_hot(self, data: TabularDataset) -> NDArray[np.float64]:
        columns: list[NDArray[np.float64]] = []
        for index, name in enumerate(self.categorical_names):
            values = data.categorical[:, index]
            for category in self.vocabulary[name]:
                columns.append((values == category).astype(np.float64))
        if not columns:
            return np.empty((len(data), 0), dtype=np.float64)
        return np.stack(columns, axis=1)

    def encoded(self, data: TabularDataset, *, log: bool) -> NDArray[np.float64]:
        """Numeric columns (signed ``log1p`` when ``log``) followed by one-hot categories.

        Unknown categories encode as all zeros. Raises ValueError on a schema mismatch or
        a non-finite value.
        """
        if (
            data.feature_names != self.numeric_names
            or data.categorical_names != self.categorical_names
        ):
            raise ValueError("data does not have the fitted schema")
        numeric = data.numeric
        if log:
            numeric = np.sign(numeric) * np.log1p(np.abs(numeric))
        matrix = np.concatenate([numeric, self._one_hot(data)], axis=1)
        if not np.isfinite(matrix).all():
            raise ValueError("non-finite input")
        return matrix

    def forest_matrix(self, data: TabularDataset) -> NDArray[np.float32]:
        """Isolation Forest input: unscaled values, like ADIS's forest preprocessing."""
        return self.encoded(data, log=False).astype(np.float32)

    def autoencoder_matrix(self, data: TabularDataset) -> NDArray[np.float32]:
        """Autoencoder input: signed log, then the fitted standardization."""
        matrix = self.encoded(data, log=True)
        scales = np.maximum(np.asarray(self.stddevs), self.scale_floor)
        scaled = (matrix - np.asarray(self.means)) / scales
        return np.asarray(scaled, dtype=np.float32)


# ------------------------------------------------------------------- Isolation Forest


@dataclass(frozen=True, slots=True)
class NativeForest:
    """A fitted forest and its ADIS-normalized default threshold."""

    estimator: IsolationForest
    threshold: float

    @classmethod
    def fit(cls, matrix: NDArray[np.float32]) -> "NativeForest":
        """Fit with the ADIS default parameters."""
        estimator = IsolationForest(**FOREST_PARAMETERS.model_dump())
        estimator.fit(matrix)
        return cls(estimator, ScoreNormalization().normalize(float(estimator.offset_)))

    def scores(self, matrix: NDArray[np.float32]) -> NDArray[np.float64]:
        """``clip(-score_samples, 0, 1)``, the ADIS isolation measure."""
        raw = self.estimator.score_samples(matrix)
        if not np.isfinite(raw).all():
            raise ValueError("non-finite forest score")
        return np.asarray(np.clip(-raw.astype(np.float64), 0.0, 1.0), dtype=np.float64)


# ------------------------------------------------------------------------ Autoencoder


class DenseNetwork(nn.Module):
    """The ADIS ``DenseAutoencoder`` for an arbitrary input width."""

    def __init__(self, width: int, parameters: AEParameters) -> None:
        super().__init__()
        dims = (
            width,
            *parameters.hidden_dims,
            parameters.latent_dim,
            *reversed(parameters.hidden_dims),
            width,
        )
        generator = torch.Generator(device="cpu").manual_seed(parameters.seed)
        layers: list[nn.Module] = []
        for index, (left, right) in enumerate(pairwise(dims)):
            linear = nn.Linear(left, right, device="meta", dtype=torch.float32).to_empty(
                device="cpu"
            )
            nn.init.kaiming_uniform_(linear.weight, a=math.sqrt(5), generator=generator)
            nn.init.uniform_(
                linear.bias, -1 / math.sqrt(left), 1 / math.sqrt(left), generator=generator
            )
            layers.append(linear)
            if index < len(dims) - 2:
                layers.append(nn.ReLU())
        self.layers = nn.Sequential(*layers)

    def forward(self, inputs: Tensor) -> Tensor:
        """Reconstruct a batch."""
        result: Tensor = self.layers(inputs)
        return result


def _errors(
    network: nn.Module, matrix: NDArray[np.float32], batch: int = 8192
) -> NDArray[np.float64]:
    network.eval()
    out: list[NDArray[np.float64]] = []
    with torch.no_grad():
        for start in range(0, len(matrix), batch):
            inputs = torch.from_numpy(matrix[start : start + batch])
            diff = inputs.double() - network(inputs).double()
            out.append(torch.mean(diff.square(), dim=1).numpy())
    errors = np.concatenate(out) if out else np.empty(0)
    if not np.isfinite(errors).all():
        raise ValueError("non-finite reconstruction error")
    return errors


class AutoencoderSummary(BaseModel):
    """What training did, for the report."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    best_epoch: int
    epochs_completed: int
    best_selection_loss: float
    training_rows: int
    selection_rows: int
    calibration_rows: int
    calibration_quantile: float
    threshold: float


@dataclass(frozen=True, slots=True)
class NativeAutoencoder:
    """A trained network, its calibrated threshold and its training summary."""

    network: DenseNetwork
    width: int
    threshold: float
    summary: AutoencoderSummary

    @classmethod
    def fit(
        cls,
        training: NDArray[np.float32],
        selection: NDArray[np.float32],
        calibration: NDArray[np.float32],
        parameters: AEParameters = AE_PARAMETERS,
    ) -> "NativeAutoencoder":
        """Fit on normal ``training`` rows; select on ``selection``; calibrate on the rest."""
        width = training.shape[1]
        network = DenseNetwork(width, parameters)
        optimizer = torch.optim.Adam(
            network.parameters(), lr=parameters.learning_rate, weight_decay=parameters.weight_decay
        )
        generator = torch.Generator(device="cpu").manual_seed(parameters.seed)
        data = torch.from_numpy(training)
        best_state = copy.deepcopy(network.state_dict())
        best_loss, progress, stale, best_epoch, epochs = math.inf, math.inf, 0, 0, 0
        for epoch in range(1, parameters.epochs + 1):
            network.train()
            order = torch.randperm(len(data), generator=generator)
            for start in range(0, len(data), parameters.batch_size):
                batch = data[order[start : start + parameters.batch_size]]
                optimizer.zero_grad(set_to_none=True)
                loss = torch.mean((batch.double() - network(batch).double()).square())
                if not torch.isfinite(loss):
                    raise ValueError("non-finite training loss")
                torch.autograd.backward(loss)
                optimizer.step()
            measured = float(_errors(network, selection).mean())
            epochs = epoch
            if measured < best_loss:
                best_state, best_loss, best_epoch = (
                    copy.deepcopy(network.state_dict()),
                    measured,
                    epoch,
                )
            if measured < progress - parameters.min_delta:
                progress, stale = measured, 0
            else:
                stale += 1
            if stale >= parameters.patience:
                break
        network.load_state_dict(best_state)
        errors = _errors(network, calibration)
        quantile = float(np.quantile(errors, parameters.calibration_quantile))
        threshold = max(quantile, NUMERICAL_FLOOR)
        summary = AutoencoderSummary(
            best_epoch=best_epoch,
            epochs_completed=epochs,
            best_selection_loss=best_loss,
            training_rows=len(training),
            selection_rows=len(selection),
            calibration_rows=len(calibration),
            calibration_quantile=parameters.calibration_quantile,
            threshold=threshold,
        )
        return cls(network, width, threshold, summary)

    def scores(self, matrix: NDArray[np.float32]) -> NDArray[np.float64]:
        """``e / (e + threshold)``: the ADIS bounded score (0.5 at the threshold)."""
        errors = _errors(self.network, matrix)
        return np.where(
            errors == 0, 0.0, 1.0 / (1.0 + self.threshold / np.where(errors == 0, 1.0, errors))
        )

    def weights_bytes(self) -> bytes:
        """The state dict, for the artifact checksum."""
        buffer = io.BytesIO()
        torch.save(self.network.state_dict(), buffer)
        return buffer.getvalue()


def selection_and_calibration(
    rows: NDArray[np.int64], fraction: float = 0.5
) -> tuple[NDArray[np.int64], NDArray[np.int64]]:
    """ADIS ``validation_subsets``: earlier rows select, the later ``fraction`` calibrates."""
    count = round(len(rows) * fraction)
    if count < 2 or len(rows) - count < 2:
        raise ValueError("too few rows for separate selection and calibration")
    return rows[:-count], rows[-count:]


# ----------------------------------------------------------------------------- Fusion


def fuse_scores(
    policy: FusionPolicy,
    isolation_forest: NDArray[np.float64],
    autoencoder: NDArray[np.float64],
    statistical: NDArray[np.float64] | None,
) -> NDArray[np.float64]:
    """Vectorized ``packages.fusion.engine.fuse`` final score (NaN = abstention).

    Only an expected abstention (``insufficient_history``) may be NaN here, which the
    policy fuses by renormalizing the remaining weights; a test proves equality with
    ``fuse`` on every case.
    """
    columns = {
        "isolation_forest": isolation_forest,
        "autoencoder": autoencoder,
        "statistical": np.full(len(isolation_forest), np.nan)
        if statistical is None
        else statistical,
    }
    numerator = np.zeros(len(isolation_forest))
    total = np.zeros(len(isolation_forest))
    for name in DETECTORS:
        available = ~np.isnan(columns[name])
        weight = policy.weights[name]
        numerator += np.where(available, weight * np.nan_to_num(columns[name]), 0.0)
        total += np.where(available, weight, 0.0)
    if np.any(total <= 0):
        raise ValueError("fusion has insufficient available detector weight")
    return np.asarray(numerator / total, dtype=np.float64)


def describe(model: NativeForest | NativeAutoencoder) -> str:
    """A short JSON description for reports."""
    if isinstance(model, NativeForest):
        return json.dumps(
            {"parameters": FOREST_PARAMETERS.model_dump(), "threshold": model.threshold}
        )
    return model.summary.model_dump_json()


def train_rows(sequence: Sequence[int]) -> NDArray[np.int64]:
    """Row indices as an int64 array."""
    return np.asarray(sequence, dtype=np.int64)
