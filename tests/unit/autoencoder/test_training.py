"""Normal selection, train-only preprocessing, chronology, checkpointing and calibration."""

import json
from collections.abc import Sequence
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pytest
import torch
from pydantic import ValidationError
from torch import Tensor
from torch.utils.data import DataLoader

from ml.datasets.normal import fingerprint, select_normal
from ml.training.ae_checkpoint import BestCheckpoint
from ml.training.autoencoder import AETrainingResult, _optimize, train, validation_subsets
from ml.training.split import split_vectors
from packages.autoencoder.metadata import AEMetadata, AEParameters, NormalDataPolicy
from packages.autoencoder.network import DenseAutoencoder, reconstruction_errors
from packages.autoencoder.preprocessing import AEPreprocessor, ScalerMetadata, encoded_features
from packages.autoencoder.weights import copy_state, load_weights
from packages.detection.errors import ArtifactStorageError, InvalidScoreError
from packages.detection.preprocessing import MATRIX_FEATURE_NAMES, model_input
from packages.features import EventFeatureVector
from tests.unit.autoencoder.conftest import PARAMETERS, POLICY
from tests.unit.detection.samples import PLAN, WEEK_PLAN, dataset, hourly, sample


def test_default_architecture_dimensions_and_local_seed() -> None:
    before = torch.random.get_rng_state().clone()
    original_dtype = torch.get_default_dtype()
    try:
        torch.set_default_dtype(torch.float64)
        network = DenseAutoencoder(AEParameters())
    finally:
        torch.set_default_dtype(original_dtype)
    assert all(parameter.dtype == torch.float32 for parameter in network.parameters())
    assert torch.equal(before, torch.random.get_rng_state())
    layers = [layer for layer in network.layers if isinstance(layer, torch.nn.Linear)]
    assert [layers[0].in_features, *[layer.out_features for layer in layers]] == [
        len(MATRIX_FEATURE_NAMES),
        32,
        16,
        4,
        16,
        32,
        len(MATRIX_FEATURE_NAMES),
    ]
    assert network(torch.zeros(7, len(MATRIX_FEATURE_NAMES))).shape == (
        7,
        len(MATRIX_FEATURE_NAMES),
    )
    repeated = DenseAutoencoder(AEParameters())
    assert all(
        torch.equal(value, repeated.state_dict()[name])
        for name, value in network.state_dict().items()
    )
    with pytest.raises(ValueError, match="shape"):
        network(torch.zeros(1, len(MATRIX_FEATURE_NAMES) - 1))


@pytest.mark.parametrize(
    "parameters",
    [
        {"latent_dim": 16},
        {"hidden_dims": (4, 8)},
        {"hidden_dims": ()},
        {"learning_rate": float("nan")},
        {"batch_size": 0},
        {"epochs": True},
        {"device": "mps"},
        {"scale_floor": 0},
        {"calibration_quantile": 1.0},
    ],
)
def test_invalid_hyperparameters_fail(parameters: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        AEParameters.model_validate(parameters)


def test_short_training_validation_and_calibration(trained_ae: AETrainingResult) -> None:
    meta = trained_ae.model.metadata
    assert meta.training.epochs_completed == 4
    assert meta.training.history[-1].training_loss < meta.training.history[0].training_loss
    assert meta.training.best_validation_loss == min(
        row.validation_loss for row in meta.training.history
    )
    assert meta.preprocessing.fitted_count == 90
    assert trained_ae.validation.count == trained_ae.test.count == 40
    assert trained_ae.test.labeled is None
    # ADIS-P2-011: the earlier half selects the checkpoint, the later half calibrates it.
    validation = split_vectors(dataset(), PLAN).validation
    selection, calibration = validation[:20], validation[20:]
    assert max(row.window_end for row in selection) < min(row.window_end for row in calibration)
    assert (meta.training.normal_validation_count, meta.training.calibration_count) == (40, 20)
    assert meta.calibration.sample_count == 20
    assert meta.training.calibration_sha256 == fingerprint(calibration)

    def errors(rows: Sequence[EventFeatureVector]) -> list[float]:
        vectors = [row.to_vector() for row in rows]
        return [row.reconstruction_error for row in trained_ae.model.score_many(vectors)]

    assert meta.training.best_validation_loss == pytest.approx(np.mean(errors(selection)))
    assert meta.calibration.error_quantile == pytest.approx(np.quantile(errors(calibration), 0.99))
    assert meta.calibration.normalize(meta.calibration.threshold) == 0.5
    assert meta.calibration.normalize(0) == 0
    assert meta.calibration.normalize(1e308) <= 1
    for invalid in (-1, float("nan"), float("inf")):
        with pytest.raises(InvalidScoreError):
            meta.calibration.normalize(invalid)


def test_validation_subsets_are_chronological_and_disjoint() -> None:
    rows = tuple(split_vectors(dataset(), PLAN).validation)

    selection, calibration = validation_subsets(rows, 0.25)

    assert (selection, calibration) == (rows[:30], rows[30:])
    assert validation_subsets(rows, 0) == (rows, rows)
    assert [len(part) for part in validation_subsets(rows, 0.9)] == [4, 36]
    for too_few, fraction in ((rows[:3], 0.5), (rows[:4], 0.9), (rows[:5], 0.1)):
        with pytest.raises(ValueError, match="model-selection and calibration"):
            validation_subsets(too_few, fraction)


def test_calibration_metadata_must_match_its_subset(trained_ae: AETrainingResult) -> None:
    stored = json.loads(trained_ae.model.metadata.model_dump_json())
    stored["training"]["calibration_count"] = 40  # claims every validation row

    with pytest.raises(ValidationError, match="metadata disagree"):
        AEMetadata.model_validate_json(json.dumps(stored))


def test_artifacts_trained_before_the_calibration_split_still_load(
    trained_ae: AETrainingResult,
) -> None:
    """A pre-ADIS-P2-011 manifest (no subset fields; calibrated on all rows) stays valid."""
    legacy = json.loads(trained_ae.model.metadata.model_dump_json())
    del legacy["parameters"]["calibration_fraction"]
    del legacy["training"]["calibration_count"]
    del legacy["training"]["calibration_sha256"]
    for field in ("require_calendar_coverage", "training_weekdays", "training_hours"):
        del legacy["provenance"][field]
    legacy["calibration"]["sample_count"] = legacy["training"]["normal_validation_count"]

    restored = AEMetadata.model_validate_json(json.dumps(legacy))

    assert restored.training.calibration_count is None
    assert restored.provenance.require_calendar_coverage is False
    legacy["calibration"]["sample_count"] = 20  # but a subset was never recorded
    with pytest.raises(ValidationError, match="metadata disagree"):
        AEMetadata.model_validate_json(json.dumps(legacy))


def test_scaler_statistics_are_training_only_and_serializable(trained_ae: AETrainingResult) -> None:
    training = split_vectors(dataset(), PLAN).training
    matrix = encoded_features([row.to_vector() for row in training])
    scaler = trained_ae.model.metadata.preprocessing
    assert scaler.means == pytest.approx(matrix.mean(axis=0))
    assert scaler.stddevs == pytest.approx(matrix.std(axis=0))
    restored = ScalerMetadata.model_validate_json(scaler.model_dump_json())
    vector = [sample(179, attack=True).to_vector()]
    assert np.array_equal(
        AEPreprocessor(restored).transform(vector), AEPreprocessor(scaler).transform(vector)
    )
    assert AEPreprocessor(scaler).metadata == scaler
    constant = AEPreprocessor.fit([sample(0).to_vector()] * 20)
    assert np.isfinite(constant.transform(vector)).all()
    assert np.allclose(
        constant.transform([sample(0).to_vector()]),
        np.zeros((1, len(MATRIX_FEATURE_NAMES))),
        atol=1e-12,
    )


def test_test_features_cannot_affect_weights_scaler_stopping_or_calibration(
    trained_ae: AETrainingResult,
) -> None:
    before = torch.random.get_rng_state().clone()
    changed = [sample(i, attack=i >= 140) for i in range(180)]
    result = train(
        changed, plan=PLAN, model_version="ae-test-v1", normal_policy=POLICY, parameters=PARAMETERS
    )
    assert torch.equal(before, torch.random.get_rng_state())
    assert result.model.metadata.preprocessing == trained_ae.model.metadata.preprocessing
    assert result.model.metadata.calibration == trained_ae.model.metadata.calibration
    assert result.model.metadata.training == trained_ae.model.metadata.training
    assert all(
        torch.equal(value, result.model._network.state_dict()[name])
        for name, value in trained_ae.model._network.state_dict().items()
    )
    assert result.test.reconstruction.mean > trained_ae.test.reconstruction.mean


def test_validation_changes_do_not_refit_scaler(trained_ae: AETrainingResult) -> None:
    result = train(
        [sample(i, attack=95 <= i < 135) for i in range(180)],
        plan=PLAN,
        model_version="changed-validation",
        normal_policy=POLICY,
        parameters=PARAMETERS,
    )
    assert result.model.metadata.preprocessing == trained_ae.model.metadata.preprocessing
    assert result.model.metadata.calibration != trained_ae.model.metadata.calibration


def test_labeled_attacks_are_excluded_from_fit_stopping_and_calibration() -> None:
    attack_indices = {10, 11, 100, 101, 150, 151}
    records = [sample(i, attack=i in attack_indices) for i in range(180)]
    labels = {row.id: int(i in attack_indices) for i, row in enumerate(records)}
    policy = NormalDataPolicy(mode="labels", reason="Synthetic fixture ground truth")
    result = train(
        records,
        plan=PLAN,
        model_version="labeled",
        normal_policy=policy,
        labels=labels,
        parameters=PARAMETERS,
    )
    selected = select_normal(records, PLAN, policy, labels)
    expected = AEPreprocessor.fit([model_input(row) for row in selected.training])
    assert result.model.metadata.preprocessing == expected.metadata
    assert result.model.metadata.training.excluded_training_count == 2
    assert result.model.metadata.training.normal_validation_count == 38
    assert result.model.metadata.calibration.sample_count == 19
    assert result.model.metadata.training.labels_sha256 is not None
    assert result.test.labeled is not None
    assert result.test.labeled.roc_auc is not None
    assert 0 <= result.test.labeled.precision <= 1
    assert 0 <= result.test.labeled.recall <= 1
    assert 0 <= result.test.labeled.f1 <= 1


def test_the_fitted_normal_cohort_must_cover_the_calendar() -> None:
    """Coverage is checked on the rows actually fitted, not only on the whole split."""
    records = hourly()
    labels = {
        row.id: int(row.features["day_of_week"] == 3 and row.window_end < WEEK_PLAN.train_until)
        for row in records
    }
    policy = NormalDataPolicy(mode="labels", reason="Synthetic fixture ground truth")

    all_normal = {row.id: 0 for row in records}
    assert len(select_normal(records, WEEK_PLAN, policy, all_normal).training) == 168
    with pytest.raises(ValueError, match=r"weekdays 6/7"):
        select_normal(records, WEEK_PLAN, policy, labels)


def test_normal_policy_is_explicit_and_labels_cannot_be_ignored() -> None:
    with pytest.raises(ValidationError):
        NormalDataPolicy(mode="reviewed_normal", reason="unreviewed")
    with pytest.raises(ValidationError):
        NormalDataPolicy(mode="labels", reason=" ")
    policy = NormalDataPolicy(mode="labels", reason="external truth")
    for labels in (None, {}, {row.id: True for row in dataset()}):
        with pytest.raises(ValueError, match="external labels"):
            select_normal(dataset(), PLAN, policy, labels)
    with pytest.raises(ValueError, match="may not be ignored"):
        select_normal(dataset(), PLAN, POLICY, {row.id: 0 for row in dataset()})
    with pytest.raises(ValueError, match="insufficient selected"):
        train(
            dataset(),
            plan=PLAN,
            model_version="missing-cohort",
            normal_policy=POLICY.model_copy(update={"host_ids": ("unknown-host",)}),
            parameters=PARAMETERS,
        )


def test_receipt_late_and_embargo_rows_are_excluded() -> None:
    records = dataset()
    records[10] = records[10].model_copy(update={"known_at": PLAN.validation_until})
    selected = select_normal(records, PLAN, POLICY, None)
    assert records[10] not in selected.training
    assert len(selected.training) == 89
    assert all(row.window_start >= PLAN.train_until for row in selected.validation)
    assert all(row.known_at < PLAN.train_until for row in selected.training)
    assert {row.id for row in selected.training}.isdisjoint(row.id for row in selected.splits.test)


@pytest.mark.parametrize(
    ("losses", "minimum_delta", "best"),
    [([3.0, 1.0, 2.0, 4.0], 0.0, 2), ([3.0, 2.99, 2.98], 1.0, 3)],
)
def test_early_stopping_restores_actual_best_checkpoint(
    tmp_path: Path, losses: list[float], minimum_delta: float, best: int
) -> None:
    parameters = PARAMETERS.model_copy(
        update={"epochs": 10, "patience": 2, "min_delta": minimum_delta}
    )
    network = DenseAutoencoder(parameters)
    snapshots: list[dict[str, Tensor]] = []

    def measured(
        model: DenseAutoencoder, loader: DataLoader[tuple[Tensor, ...]], device: torch.device
    ) -> float:
        snapshots.append(copy_state(model.state_dict()))
        return losses[len(snapshots) - 1]

    path = tmp_path / "best.pt"
    checkpoint = BestCheckpoint(path)
    with patch("ml.training.autoencoder.validation_loss", side_effect=measured):
        history, best_epoch = _optimize(
            network, torch.ones(20, 16), torch.ones(20, 16), parameters, checkpoint
        )
    assert len(history) == len(losses)
    assert best_epoch == best
    assert all(
        torch.equal(value, snapshots[best - 1][name])
        for name, value in network.state_dict().items()
    )
    restored = load_weights(path.read_bytes(), network.state_dict())
    assert all(torch.equal(value, restored[name]) for name, value in network.state_dict().items())
    if best != len(snapshots):
        assert any(
            not torch.equal(value, snapshots[-1][name])
            for name, value in network.state_dict().items()
        )
    with pytest.raises(ArtifactStorageError, match="already exists"):
        BestCheckpoint(path).save(dict(network.state_dict()))


def test_reconstruction_error_contract() -> None:
    inputs = torch.tensor([[1.0, 2.0], [3.0, 4.0]])
    assert reconstruction_errors(inputs, torch.zeros_like(inputs)).tolist() == [2.5, 12.5]
    assert reconstruction_errors(inputs, inputs).tolist() == [0, 0]
    with pytest.raises(ValueError, match="shape"):
        reconstruction_errors(inputs, torch.zeros(1, 2))
