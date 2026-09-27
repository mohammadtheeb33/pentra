"""Inference-only Autoencoder with cached weights, scaler and calibration."""

from collections.abc import Sequence
from dataclasses import dataclass

import numpy as np
import torch
from numpy.typing import NDArray

from packages.autoencoder.errors import DeviceError
from packages.autoencoder.metadata import AEMetadata
from packages.autoencoder.network import DenseAutoencoder, reconstruction_errors, resolve_device
from packages.autoencoder.preprocessing import AEPreprocessor
from packages.detection.errors import ArtifactCorruptError, InvalidScoreError
from packages.detection.preprocessing import MATRIX_FEATURE_NAMES
from packages.features import FeatureVector


@dataclass(frozen=True, slots=True)
class AEScore:
    """Raw normalized-space MSE and the independent calibrated ADIS score."""

    reconstruction_error: float
    autoencoder_anomaly_score: float

    @property
    def anomaly_score(self) -> float:
        """Generic per-detector alias; no combination with another detector."""
        return self.autoencoder_anomaly_score


class AutoencoderModel:
    """Own one loaded model; expose batched inference with no fitting or artifact I/O."""

    def __init__(
        self,
        network: DenseAutoencoder,
        metadata: AEMetadata,
        *,
        device: str = "cpu",
        batch_size: int = 256,
    ) -> None:
        self.metadata = AEMetadata.model_validate(metadata.model_dump())
        self._preprocessor = AEPreprocessor(self.metadata.preprocessing)
        if not 1 <= batch_size <= 4096:
            raise ValueError("inference batch_size must be between 1 and 4096")
        expected = DenseAutoencoder(self.metadata.parameters)
        if (
            type(network) is not DenseAutoencoder
            or repr(network) != repr(expected)
            or self.metadata.input_dim != len(MATRIX_FEATURE_NAMES)
            or any(not torch.isfinite(value).all() for value in network.state_dict().values())
        ):
            raise ArtifactCorruptError("Autoencoder architecture or weights disagree with metadata")
        self._device = resolve_device(device)
        self._batch_size = batch_size
        try:
            self._network = network.to(self._device)
            self._network.eval()
            self._network.requires_grad_(False)
        except (RuntimeError, AssertionError):
            raise DeviceError("Autoencoder could not move to the configured device") from None
        # Fail before consuming Kafka if even a finite, correctly shaped probe cannot run.
        self.errors(np.zeros((1, self.metadata.input_dim), dtype=np.float32))

    def errors(self, matrix: NDArray[np.float32]) -> tuple[float, ...]:
        """Evaluate already preprocessed rows in bounded batches, retaining only scalar errors."""
        if matrix.ndim != 2 or matrix.shape[1] != self.metadata.input_dim or not len(matrix):
            raise InvalidScoreError("invalid preprocessed Autoencoder matrix shape")
        errors: list[float] = []
        try:
            self._network.eval()
            with torch.no_grad():
                for start in range(0, len(matrix), self._batch_size):
                    inputs = torch.from_numpy(matrix[start : start + self._batch_size]).to(
                        self._device
                    )
                    values = reconstruction_errors(inputs, self._network(inputs))
                    if not torch.isfinite(values).all():
                        raise ValueError("non-finite reconstruction loss")
                    errors.extend(float(value) for value in values.cpu().tolist())
        except (RuntimeError, ValueError, AssertionError):
            raise InvalidScoreError("Autoencoder inference or device execution failed") from None
        return tuple(errors)

    def score(self, vector: FeatureVector) -> AEScore:
        """Score one canonical vector using only the persisted preprocessing/calibration."""
        return self.score_many([vector])[0]

    def score_many(self, vectors: Sequence[FeatureVector]) -> tuple[AEScore, ...]:
        """Transform and infer in bounded batches without retaining reconstruction tensors."""
        if not vectors:
            # The canonical preprocessor supplies the shared invalid-input classification.
            self._preprocessor.transform(vectors)
        scores: list[AEScore] = []
        for start in range(0, len(vectors), self._batch_size):
            matrix = self._preprocessor.transform(vectors[start : start + self._batch_size])
            scores.extend(
                AEScore(error, self.metadata.calibration.normalize(error))
                for error in self.errors(matrix)
            )
        return tuple(scores)
