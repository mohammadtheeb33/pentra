"""Offline normal-only Autoencoder training using the existing purged chronological splits."""

import asyncio
import logging
import math
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import numpy as np
import torch
from torch import Tensor
from torch.utils.data import DataLoader, TensorDataset

from ml.datasets.features import FeatureSource
from ml.datasets.normal import fingerprint, select_normal
from ml.datasets.windows import WindowSource
from ml.evaluation.autoencoder import AEEvaluation, evaluate
from ml.training.ae_checkpoint import BestCheckpoint
from ml.training.split import SplitPlan, calendar_coverage
from packages.autoencoder.artifacts import runtime_versions
from packages.autoencoder.errors import TrainingError
from packages.autoencoder.metadata import (
    NUMERICAL_FLOOR,
    AEMetadata,
    AEParameters,
    Calibration,
    EpochLoss,
    NormalDataPolicy,
    TrainingSummary,
)
from packages.autoencoder.model import AutoencoderModel
from packages.autoencoder.network import DenseAutoencoder, reconstruction_errors, resolve_device
from packages.autoencoder.preprocessing import AEPreprocessor
from packages.detection.artifacts import validate_model_version
from packages.detection.model import TrainingProvenance
from packages.detection.preprocessing import model_input
from packages.features import FEATURE_SET_VERSION
from packages.features.window_record import AnyFeatureVector

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AETrainingResult:
    """Restored best model with training, tuning/calibration and untouched test reports."""

    model: AutoencoderModel
    training: AEEvaluation
    normal_validation: AEEvaluation
    validation: AEEvaluation
    test: AEEvaluation


def validation_loss(
    network: DenseAutoencoder, loader: DataLoader[tuple[Tensor, ...]], device: torch.device
) -> float:
    """Evaluate sample-weighted validation MSE without gradients or optimizer updates."""
    network.eval()
    total, count = 0.0, 0
    with torch.no_grad():
        for (batch,) in loader:
            inputs = batch.to(device)
            errors = reconstruction_errors(inputs, network(inputs))
            total += float(errors.sum().item())
            count += len(inputs)
    loss = total / count
    if not math.isfinite(loss):
        raise TrainingError("non-finite Autoencoder validation loss")
    return loss


def validation_subsets(
    rows: Sequence[AnyFeatureVector], fraction: float
) -> tuple[tuple[AnyFeatureVector, ...], tuple[AnyFeatureVector, ...]]:
    """Split chronological normal validation into model-selection and calibration rows.

    The later ``fraction`` of the rows calibrates the threshold; the earlier rows select
    the checkpoint, so the threshold is not tuned on the data that chose the weights.
    ``fraction == 0`` uses every row for both.

    Raises:
        ValueError: When either subset would be too small to be meaningful.
    """
    ordered = tuple(rows)
    if fraction == 0:
        return ordered, ordered
    count = round(len(ordered) * fraction)
    if count < 2 or len(ordered) - count < 2:
        raise ValueError(
            "insufficient normal validation rows for separate model-selection and "
            "calibration subsets"
        )
    return ordered[:-count], ordered[-count:]


def _optimize(
    network: DenseAutoencoder,
    training: Tensor,
    validation: Tensor,
    parameters: AEParameters,
    checkpoint: BestCheckpoint,
) -> tuple[tuple[EpochLoss, ...], int]:
    device = resolve_device(parameters.device)
    network.to(device)
    generator = torch.Generator(device="cpu").manual_seed(parameters.seed)
    training_loader: DataLoader[tuple[Tensor, ...]] = DataLoader(
        TensorDataset(training),
        batch_size=parameters.batch_size,
        shuffle=True,
        generator=generator,
        num_workers=0,
    )
    validation_loader: DataLoader[tuple[Tensor, ...]] = DataLoader(
        TensorDataset(validation),
        batch_size=parameters.batch_size,
        shuffle=False,
        generator=torch.Generator(device="cpu").manual_seed(parameters.seed),
        num_workers=0,
    )
    optimizer = torch.optim.Adam(
        network.parameters(), lr=parameters.learning_rate, weight_decay=parameters.weight_decay
    )
    history: list[EpochLoss] = []
    best_loss, progress_loss = math.inf, math.inf
    stale, best_epoch = 0, 0
    for epoch in range(1, parameters.epochs + 1):
        network.train()
        total, count = 0.0, 0
        for (batch,) in training_loader:
            inputs = batch.to(device)
            optimizer.zero_grad(set_to_none=True)
            loss = reconstruction_errors(inputs, network(inputs)).mean()
            if not torch.isfinite(loss):
                raise TrainingError("non-finite Autoencoder training loss")
            torch.autograd.backward(loss)
            if any(
                p.grad is not None and not torch.isfinite(p.grad).all()
                for p in network.parameters()
            ):
                raise TrainingError("non-finite Autoencoder gradients")
            optimizer.step()
            if any(not torch.isfinite(p).all() for p in network.parameters()):
                raise TrainingError("non-finite Autoencoder parameters")
            total += float(loss.item()) * len(inputs)
            count += len(inputs)
        measured = validation_loss(network, validation_loader, device)
        history.append(
            EpochLoss(epoch=epoch, training_loss=total / count, validation_loss=measured)
        )
        # Always save the true lowest validation loss, even when below min_delta.
        if measured < best_loss:
            checkpoint.save(dict(network.state_dict()))
            best_loss, best_epoch = measured, epoch
        if measured < progress_loss - parameters.min_delta:
            progress_loss, stale = measured, 0
        else:
            stale += 1
        if stale >= parameters.patience:
            break
    network.load_state_dict(checkpoint.restore(dict(network.state_dict())), strict=True)
    network.eval()
    return tuple(history), best_epoch


def train(
    records: Sequence[AnyFeatureVector],
    *,
    plan: SplitPlan,
    model_version: str,
    normal_policy: NormalDataPolicy,
    parameters: AEParameters | None = None,
    labels: Mapping[UUID, int] | None = None,
    model_name: str = "autoencoder",
    checkpoint_path: Path | None = None,
) -> AETrainingResult:
    """Fit scaler/weights on normal training rows, select/calibrate on normal validation only."""
    validate_model_version(model_version)
    validate_model_version(model_name)
    parameters = AEParameters.model_validate((parameters or AEParameters()).model_dump())
    normal_policy = NormalDataPolicy.model_validate(normal_policy.model_dump())
    selected = select_normal(records, plan, normal_policy, labels)
    coverage = calendar_coverage(selected.training)
    if (
        len(selected.training) < parameters.min_normal_training
        or len(selected.validation) < parameters.min_normal_validation
    ):
        raise ValueError("insufficient selected normal training or validation history")
    selection_rows, calibration_rows = validation_subsets(
        selected.validation, parameters.calibration_fraction
    )
    scaler = AEPreprocessor.fit(
        [model_input(row) for row in selected.training], scale_floor=parameters.scale_floor
    )
    training = torch.from_numpy(scaler.transform([model_input(row) for row in selected.training]))
    validation = torch.from_numpy(scaler.transform([model_input(row) for row in selection_rows]))
    calibration_inputs = torch.from_numpy(
        scaler.transform([model_input(row) for row in calibration_rows])
    )
    width = len(scaler.metadata.matrix_feature_names)
    network = DenseAutoencoder(parameters, width=width)
    with tempfile.TemporaryDirectory(prefix="adis-ae-") as temporary:
        checkpoint = BestCheckpoint(checkpoint_path or Path(temporary) / "best.pt")
        try:
            history, best_epoch = _optimize(network, training, validation, parameters, checkpoint)
        except (RuntimeError, ValueError, AssertionError):
            raise TrainingError("Autoencoder training or device execution failed") from None
    # Calibrate restored weights on rows that did not select them. Test rows have not been
    # transformed or passed to the net.
    device = resolve_device(parameters.device)
    errors: list[float] = []
    with torch.no_grad():
        for start in range(0, len(calibration_inputs), parameters.batch_size):
            batch = calibration_inputs[start : start + parameters.batch_size]
            inputs = batch.to(device)
            errors.extend(
                float(value)
                for value in reconstruction_errors(inputs, network(inputs)).cpu().tolist()
            )
    quantile = float(np.quantile(errors, parameters.calibration_quantile))
    numerical_floor = NUMERICAL_FLOOR
    calibration = Calibration(
        quantile=parameters.calibration_quantile,
        error_quantile=quantile,
        threshold=max(quantile, numerical_floor),
        numerical_floor=numerical_floor,
        sample_count=len(errors),
    )
    summary = TrainingSummary(
        best_epoch=best_epoch,
        best_validation_loss=history[best_epoch - 1].validation_loss,
        epochs_completed=len(history),
        stopped_early=len(history) < parameters.epochs,
        normal_training_count=len(selected.training),
        normal_validation_count=len(selected.validation),
        excluded_training_count=len(selected.splits.training) - len(selected.training),
        normal_validation_sha256=fingerprint(selected.validation),
        labels_sha256=selected.labels_sha256,
        history=history,
        calibration_count=len(calibration_rows),
        calibration_sha256=fingerprint(calibration_rows),
    )
    model = AutoencoderModel(
        network,
        AEMetadata(
            model_name=model_name,
            model_version=model_version,
            trained_at=datetime.now(UTC),
            input_dim=width,
            parameters=parameters,
            preprocessing=scaler.metadata,
            calibration=calibration,
            normal_policy=normal_policy,
            training=summary,
            provenance=TrainingProvenance(
                **plan.model_dump(),
                training_weekdays=coverage.weekdays,
                training_hours=coverage.hours,
                training_count=len(selected.training),
                validation_count=len(selected.splits.validation),
                test_count=len(selected.splits.test),
                purged_count=selected.splits.purged_count,
                training_sha256=fingerprint(selected.training),
            ),
            **runtime_versions(),
        ),
        device=parameters.device,
        batch_size=parameters.batch_size,
    )

    def subset(rows: Sequence[AnyFeatureVector]) -> dict[UUID, int] | None:
        return None if labels is None else {row.id: labels[row.id] for row in rows}

    result = AETrainingResult(
        model,
        evaluate(model, selected.training, labels=subset(selected.training)),
        evaluate(model, selected.validation, labels=subset(selected.validation)),
        evaluate(model, selected.splits.validation, labels=subset(selected.splits.validation)),
        evaluate(model, selected.splits.test, labels=subset(selected.splits.test)),
    )
    logger.info(
        "autoencoder trained",
        extra={
            "action": "autoencoder_trained",
            "model_type": "autoencoder",
            "model_version": model_version,
            "best_epoch": best_epoch,
            "epochs_completed": len(history),
            "normal_training_count": len(selected.training),
            "normal_validation_count": len(selected.validation),
            "validation_loss": summary.best_validation_loss,
            "calibration_threshold": calibration.threshold,
        },
    )
    return result


async def train_from_source(
    source: FeatureSource | WindowSource,
    *,
    plan: SplitPlan,
    model_version: str,
    normal_policy: NormalDataPolicy,
    parameters: AEParameters,
    labels: Mapping[UUID, int] | None = None,
    model_name: str = "autoencoder",
    checkpoint_path: Path | None = None,
    feature_schema_version: str = FEATURE_SET_VERSION,
) -> AETrainingResult:
    """Use the existing bounded repository snapshot and run training off the event loop."""
    records = await source.load(
        since=plan.since, until=plan.test_until, feature_schema_version=feature_schema_version
    )
    return await asyncio.to_thread(
        train,
        records,
        plan=plan,
        model_version=model_version,
        normal_policy=normal_policy,
        parameters=parameters,
        labels=labels,
        model_name=model_name,
        checkpoint_path=checkpoint_path,
    )
