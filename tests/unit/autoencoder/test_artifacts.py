"""Scaler/architecture integrity, tensor-only artifact roundtrip and explicit inference failures."""

import hashlib
import io
import json
import zipfile
from collections.abc import Callable
from unittest.mock import patch

import numpy as np
import pytest
import torch

from ml.evaluation.autoencoder import evaluate
from ml.training.autoencoder import AETrainingResult
from packages.autoencoder.artifacts import deserialize_model, serialize_model
from packages.autoencoder.errors import DeviceError
from packages.autoencoder.metadata import Calibration
from packages.autoencoder.network import resolve_device
from packages.autoencoder.weights import dump_weights
from packages.detection.errors import (
    ArtifactCorruptError,
    InvalidFeatureError,
    InvalidScoreError,
    ModelVersionError,
    SchemaMismatchError,
)
from packages.features import FeatureVector
from tests.unit.detection.samples import sample


def changed_bundle(data: bytes, change: Callable[[dict[str, object]], None]) -> bytes:
    """Change parsed manifest metadata while leaving the weight checksum independently intact."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = json.loads(archive.read("manifest.json"))
        weights = archive.read("weights.pt")
    change(manifest["metadata"])
    return bundle(json.dumps(manifest).encode(), weights)


def bundle(manifest: bytes, weights: bytes) -> bytes:
    """Construct a test bundle without validating intentionally corrupt fixtures."""
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        archive.writestr("manifest.json", manifest)
        archive.writestr("weights.pt", weights)
    return output.getvalue()


def test_artifact_roundtrip_and_cached_cpu_inference(trained_ae: AETrainingResult) -> None:
    data = serialize_model(trained_ae.model)
    with patch("packages.autoencoder.weights.torch.load", wraps=torch.load) as loader:
        restored = deserialize_model(data, expected_version="ae-test-v1", batch_size=1)
    assert loader.call_args.kwargs["weights_only"] is True
    assert loader.call_args.kwargs["map_location"] == "cpu"
    assert restored.metadata == trained_ae.model.metadata
    assert next(restored._network.parameters()).device.type == "cpu"
    assert not restored._network.training
    assert all(not parameter.requires_grad for parameter in restored._network.parameters())
    vectors = [sample(i).to_vector() for i in range(20)]
    first = restored.score_many(vectors)
    assert restored.score_many(vectors) == first
    assert [value.reconstruction_error for value in first] == pytest.approx(
        [value.reconstruction_error for value in trained_ae.model.score_many(vectors)], rel=1e-6
    )
    assert all(0 <= value.anomaly_score <= 1 for value in first)
    assert (
        restored.score(sample(179, attack=True).to_vector()).anomaly_score
        > restored.score(sample(179).to_vector()).anomaly_score
    )


@pytest.mark.parametrize(
    "change",
    [
        lambda m: m.pop("preprocessing"),
        lambda m: m.update(input_dim=15),
        lambda m: m.update(model_type="isolation_forest"),
        lambda m: m.update(architecture_version="unknown"),
        lambda m: m.update(preprocessing={}),
        lambda m: m.update(calibration={}),
    ],
)
def test_bad_manifest_is_never_loaded(
    trained_ae: AETrainingResult, change: Callable[[dict[str, object]], None]
) -> None:
    with pytest.raises(ArtifactCorruptError):
        deserialize_model(
            changed_bundle(serialize_model(trained_ae.model), change), expected_version="ae-test-v1"
        )


@pytest.mark.parametrize(
    ("section", "field", "value", "error"),
    [
        ("preprocessing", "feature_schema_version", "future", SchemaMismatchError),
        ("preprocessing", "feature_names", ["wrong"] * 14, SchemaMismatchError),
        ("preprocessing", "means", [0], ArtifactCorruptError),
        ("preprocessing", "stddevs", [-1] * 16, ArtifactCorruptError),
        ("preprocessing", "scale_floor", 0, ArtifactCorruptError),
        ("preprocessing", "means", [1e308] * 16, ArtifactCorruptError),
        ("preprocessing", "stddevs", [1e308] * 16, ArtifactCorruptError),
        ("preprocessing", "means", [float("nan")] * 16, ArtifactCorruptError),
        ("parameters", "hidden_dims", [12, 6], ArtifactCorruptError),
        ("calibration", "threshold", 0, ArtifactCorruptError),
    ],
)
def test_incompatible_scaler_architecture_and_calibration(
    trained_ae: AETrainingResult, section: str, field: str, value: object, error: type[Exception]
) -> None:
    def change(metadata: dict[str, object]) -> None:
        document = metadata[section]
        assert isinstance(document, dict)
        document[field] = value

    with pytest.raises(error):
        deserialize_model(
            changed_bundle(serialize_model(trained_ae.model), change), expected_version="ae-test-v1"
        )


def test_wrong_version_runtime_and_corrupt_bytes_fail(trained_ae: AETrainingResult) -> None:
    data = serialize_model(trained_ae.model)
    with pytest.raises(ModelVersionError):
        deserialize_model(data, expected_version="wrong-version")
    with pytest.raises(ModelVersionError):
        deserialize_model(
            changed_bundle(data, lambda m: m.update(torch_version="0.0")),
            expected_version="ae-test-v1",
        )
    for broken in (b"", b"bad archive", data[:100]):
        with pytest.raises(ArtifactCorruptError):
            deserialize_model(broken, expected_version="ae-test-v1")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        manifest = archive.read("manifest.json")
        weights = archive.read("weights.pt")
    with pytest.raises(ArtifactCorruptError, match="checksum"):
        deserialize_model(bundle(manifest, weights[:-1] + b"x"), expected_version="ae-test-v1")


@pytest.mark.parametrize("mode", ["missing", "shape", "nan", "dtype", "object"])
def test_invalid_state_dict_fails_even_with_recomputed_checksum(
    trained_ae: AETrainingResult, mode: str
) -> None:
    state = {name: value.clone() for name, value in trained_ae.model._network.state_dict().items()}
    first = next(iter(state))
    if mode == "missing":
        del state[first]
    elif mode == "shape":
        state[first] = torch.zeros(1)
    elif mode == "nan":
        state[first].fill_(float("nan"))
    elif mode == "dtype":
        state[first] = state[first].double()
    if mode == "object":
        stream = io.BytesIO()
        torch.save({"unexpected": "not tensors"}, stream)
        weights = stream.getvalue()
    else:
        weights = dump_weights(state)
    with zipfile.ZipFile(io.BytesIO(serialize_model(trained_ae.model))) as archive:
        manifest = json.loads(archive.read("manifest.json"))
    manifest["weights_sha256"] = hashlib.sha256(weights).hexdigest()
    with pytest.raises(ArtifactCorruptError, match="state_dict"):
        deserialize_model(
            bundle(json.dumps(manifest).encode(), weights), expected_version="ae-test-v1"
        )


@pytest.mark.parametrize(
    "value", [None, float("nan"), float("inf"), float("-inf"), "12", True, 1e100]
)
def test_invalid_input_never_becomes_zero(trained_ae: AETrainingResult, value: object) -> None:
    vector = sample(0).to_vector().model_copy(update={"event_rate": value})
    with pytest.raises(InvalidFeatureError):
        trained_ae.model.score(vector)


def test_missing_input_and_schema_mismatch(trained_ae: AETrainingResult) -> None:
    vector = sample(0).to_vector()
    document = vector.model_dump()
    del document["bytes_sent_5m"]
    with pytest.raises(InvalidFeatureError):
        trained_ae.model.score(FeatureVector.model_construct(**document))
    with pytest.raises(SchemaMismatchError):
        trained_ae.model.score(vector.model_copy(update={"feature_set_version": "unknown"}))
    with pytest.raises(InvalidFeatureError):
        trained_ae.model.score_many([])


@pytest.mark.parametrize(
    "output",
    [torch.full((1, 16), float("nan")), torch.full((1, 16), float("inf")), torch.zeros(1, 15)],
)
def test_invalid_output_and_device_runtime_failure_are_explicit(
    trained_ae: AETrainingResult, output: torch.Tensor
) -> None:
    with (
        patch.object(trained_ae.model._network, "forward", return_value=output),
        pytest.raises(InvalidScoreError),
    ):
        trained_ae.model.score(sample(0).to_vector())
    with (
        patch.object(
            trained_ae.model._network, "forward", side_effect=RuntimeError("private-device-data")
        ),
        pytest.raises(InvalidScoreError) as failure,
    ):
        trained_ae.model.score(sample(0).to_vector())
    assert "private-device-data" not in str(failure.value)


def test_eval_and_no_grad_are_enforced(trained_ae: AETrainingResult) -> None:
    original = trained_ae.model._network.forward

    def checked(inputs: torch.Tensor) -> torch.Tensor:
        assert not torch.is_grad_enabled()
        assert not trained_ae.model._network.training
        return original(inputs)

    with patch.object(trained_ae.model._network, "forward", side_effect=checked):
        trained_ae.model.score(sample(1).to_vector())


def test_device_configuration_fails_without_silent_fallback() -> None:
    assert resolve_device("cpu").type == "cpu"
    with patch("torch.cuda.is_available", return_value=False), pytest.raises(DeviceError):
        resolve_device("cuda:0")
    with pytest.raises(DeviceError):
        resolve_device("unsupported")


def test_degenerate_calibration_remains_finite() -> None:
    floor = float(np.finfo(np.float32).eps)
    calibration = Calibration(
        quantile=0.99, error_quantile=0, threshold=floor, numerical_floor=floor, sample_count=20
    )
    assert calibration.normalize(0) == 0
    assert calibration.normalize(floor) == 0.5
    assert 0 < calibration.normalize(1) <= 1


def test_evaluation_never_invents_labels_and_handles_single_class(
    trained_ae: AETrainingResult,
) -> None:
    records = [sample(150), sample(151, attack=True)]
    measured = evaluate(trained_ae.model, records, labels={records[0].id: 0, records[1].id: 1})
    assert measured.labeled is not None
    assert measured.labeled.roc_auc == 1
    assert measured.labeled.false_positive_rate is not None
    one_class = evaluate(trained_ae.model, records, labels={row.id: 1 for row in records})
    assert one_class.labeled is not None
    assert one_class.labeled.roc_auc is None
    assert one_class.labeled.false_positive_rate is None
    with pytest.raises(ValueError, match="labels"):
        evaluate(trained_ae.model, records, labels={})
