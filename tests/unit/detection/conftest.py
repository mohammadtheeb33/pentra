"""Fitted fixture reused read-only across inference and serialization tests."""

import pytest

from ml.training.isolation_forest import TrainingResult, train
from packages.detection.model import ForestParameters
from tests.unit.detection.samples import PLAN, dataset


@pytest.fixture(scope="module")
def trained() -> TrainingResult:
    """Fit a small real forest, including both evaluation partitions."""
    return train(
        dataset(),
        plan=PLAN,
        model_version="test-v1",
        parameters=ForestParameters(n_estimators=16, max_samples=64),
    )
