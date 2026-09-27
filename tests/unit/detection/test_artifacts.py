"""Exact model round trips, metadata integrity and immutable artifact storage."""

import asyncio
import hashlib
import io
import json
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest
import skops.io as sio
from sklearn.ensemble import RandomForestRegressor

from ml.training.isolation_forest import TrainingResult
from packages.detection.artifacts import (
    LocalArtifactStore,
    deserialize_model,
    load_model,
    serialize_model,
)
from packages.detection.errors import (
    ArtifactCorruptError,
    ArtifactMissingError,
    ArtifactStorageError,
    ModelVersionError,
    SchemaMismatchError,
)
from tests.unit.detection.samples import sample


def rewrite(
    data: bytes,
    *,
    metadata: dict[str, object] | None = None,
    estimator: bytes | None = None,
    fix_digest: bool = False,
) -> bytes:
    """Mutate test bundles without bypassing the real loader."""
    with zipfile.ZipFile(io.BytesIO(data)) as bundle:
        manifest = json.loads(bundle.read("manifest.json"))
        original = bundle.read("estimator.skops")
    if metadata:
        manifest["metadata"].update(metadata)
    payload = estimator if estimator is not None else original
    if fix_digest:
        manifest["estimator_sha256"] = hashlib.sha256(payload).hexdigest()
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        bundle.writestr("manifest.json", json.dumps(manifest))
        bundle.writestr("estimator.skops", payload)
    return buffer.getvalue()


def test_serialization_preserves_metadata_and_deterministic_scores(trained: TrainingResult) -> None:
    restored = deserialize_model(serialize_model(trained.model), expected_version="test-v1")
    assert restored.metadata == trained.model.metadata
    assert restored.score(sample(2).to_vector()) == trained.model.score(sample(2).to_vector())
    assert restored.score(sample(170, attack=True).to_vector()) == trained.model.score(
        sample(170, attack=True).to_vector()
    )


@pytest.mark.parametrize("data", [b"", b"not a model", b"PK\x03\x04corrupt"])
def test_corrupt_artifacts_fail_clearly(data: bytes) -> None:
    with pytest.raises(ArtifactCorruptError):
        deserialize_model(data, expected_version="test-v1")


def test_wrong_version_dependency_and_checksum_are_rejected(trained: TrainingResult) -> None:
    data = serialize_model(trained.model)
    with pytest.raises(ModelVersionError, match="requested"):
        deserialize_model(data, expected_version="other-version")
    with pytest.raises(ModelVersionError, match="dependency"):
        deserialize_model(
            rewrite(data, metadata={"sklearn_version": "0.0"}), expected_version="test-v1"
        )
    with pytest.raises(ArtifactCorruptError, match="checksum"):
        deserialize_model(rewrite(data, estimator=b"broken"), expected_version="test-v1")
    with pytest.raises(ArtifactCorruptError):
        deserialize_model(
            rewrite(data, metadata={"artifact_format_version": 2}), expected_version="test-v1"
        )


def test_feature_order_and_schema_in_artifact_are_enforced(trained: TrainingResult) -> None:
    data = serialize_model(trained.model)
    metadata = trained.model.metadata.preprocessing.model_dump()
    metadata["feature_names"] = list(reversed(metadata["feature_names"]))
    with pytest.raises(SchemaMismatchError):
        deserialize_model(
            rewrite(data, metadata={"preprocessing": metadata}), expected_version="test-v1"
        )


def test_estimator_family_and_parameters_must_match_metadata(trained: TrainingResult) -> None:
    data = serialize_model(trained.model)
    wrong_family = sio.dumps(RandomForestRegressor(n_estimators=1))
    with pytest.raises(ArtifactCorruptError):
        deserialize_model(
            rewrite(data, estimator=wrong_family, fix_digest=True), expected_version="test-v1"
        )
    params = trained.model.metadata.parameters.model_dump()
    params["n_estimators"] += 1
    with pytest.raises(ArtifactCorruptError, match="metadata"):
        deserialize_model(
            rewrite(data, metadata={"parameters": params}), expected_version="test-v1"
        )


def test_unknown_skops_types_are_never_auto_trusted(trained: TrainingResult) -> None:
    with (
        patch(
            "packages.detection.artifacts.sio.get_untrusted_types", return_value=["untrusted.Class"]
        ),
        patch("packages.detection.artifacts.sio.loads") as load,
    ):
        with pytest.raises(ArtifactCorruptError, match="untrusted"):
            deserialize_model(serialize_model(trained.model), expected_version="test-v1")
        load.assert_not_called()


def test_integer_feature_count_cannot_replace_fraction_in_metadata(trained: TrainingResult) -> None:
    # Python equality says 1 == 1.0; sklearn interprets them as one vs all features.
    params = trained.model.metadata.parameters.model_dump()
    assert params["max_features"] == 1.0
    params["max_features"] = 1
    with pytest.raises(ArtifactCorruptError, match="metadata"):
        deserialize_model(
            rewrite(serialize_model(trained.model), metadata={"parameters": params}),
            expected_version="test-v1",
        )


@pytest.mark.parametrize(
    "name", ["../escape", "..", "https://example.test/model", "C:\\private", "", "v/1"]
)
async def test_store_rejects_paths_and_urls(tmp_path: Path, name: str) -> None:
    with pytest.raises(ModelVersionError):
        await LocalArtifactStore(tmp_path).read(name)


async def test_local_artifact_is_atomic_immutable_and_loadable(
    tmp_path: Path, trained: TrainingResult
) -> None:
    store = LocalArtifactStore(tmp_path / "models")
    data = serialize_model(trained.model)
    await store.write("test-v1", data)
    model = await load_model(store, "test-v1")
    assert model.metadata == trained.model.metadata
    with pytest.raises(ArtifactStorageError, match="already exists"):
        await store.write("test-v1", data)
    assert await store.read("test-v1") == data
    assert sorted(p.name for p in (tmp_path / "models").iterdir()) == ["test-v1.adis"]


async def test_missing_and_unavailable_storage_are_distinct(tmp_path: Path) -> None:
    store = LocalArtifactStore(tmp_path)
    with pytest.raises(ArtifactMissingError):
        await store.read("missing")
    with (
        patch.object(Path, "open", side_effect=PermissionError("sensitive-path")),
        pytest.raises(ArtifactStorageError) as caught,
    ):
        await store.read("unavailable")
    assert "sensitive" not in str(caught.value)


async def test_concurrent_writes_never_replace_a_version(
    tmp_path: Path, trained: TrainingResult
) -> None:
    store = LocalArtifactStore(tmp_path)
    data = serialize_model(trained.model)
    results = await asyncio.gather(
        store.write("test-v1", data), store.write("test-v1", data), return_exceptions=True
    )
    assert sum(result is None for result in results) == 1
    assert sum(isinstance(result, ArtifactStorageError) for result in results) == 1
    assert await store.read("test-v1") == data
