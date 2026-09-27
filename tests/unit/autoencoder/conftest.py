"""Real CPU checkpoint shared read-only within each test module."""

import pytest

from ml.training.autoencoder import AETrainingResult, train
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from tests.unit.detection.samples import PLAN, dataset

POLICY = NormalDataPolicy(
    mode="reviewed_normal", reason="Synthetic normal unit fixture only", host_ids=("test-host",)
)
PARAMETERS = AEParameters(hidden_dims=(8, 4), latent_dim=2, epochs=4, batch_size=32)


@pytest.fixture(scope="module")
def trained_ae() -> AETrainingResult:
    """Fit a tiny real model with purged splits, early stopping and validation calibration."""
    return train(
        dataset(),
        plan=PLAN,
        model_version="ae-test-v1",
        normal_policy=POLICY,
        parameters=PARAMETERS,
    )
