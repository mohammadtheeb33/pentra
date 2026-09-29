"""The DQN artifact format and the registry's DQN validator."""

import io
import json
import zipfile
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import numpy as np
import pytest

from packages.database.models.model_versions import ModelStatus
from packages.dqn import artifacts
from packages.dqn.artifacts import MAX_ARTIFACT_BYTES, deserialize_policy, serialize_policy
from packages.dqn.contract import OBSERVATION_VERSION, PREPROCESSING_VERSION
from packages.dqn.errors import DQNArtifactError, DQNCompatibilityError
from packages.dqn.policy import DQNPolicy
from packages.model_registry.domain import ModelVersion
from packages.model_registry.dqn import DQNValidator
from packages.model_registry.errors import CompatibilityError, IntegrityError
from tests.unit.dqn.support import TINY, policy

OBSERVATIONS = np.random.default_rng(0).random((20, 16), dtype=np.float32)


def members(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def repack(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def edited_manifest(data: bytes, edit: Any) -> bytes:  # noqa: ANN401
    files = members(data)
    manifest = json.loads(files["manifest.json"])
    edit(manifest)
    files["manifest.json"] = json.dumps(manifest).encode()
    return repack(files)


# ---------------------------------------------------------------------------- round trip


def test_round_trip_is_exact() -> None:
    original = policy()
    data = serialize_policy(original)
    loaded = deserialize_policy(data, expected_version="v1")

    assert serialize_policy(loaded) == data
    assert loaded.metadata == original.metadata
    assert loaded.policy_version == original.policy_version
    assert np.array_equal(loaded.q_values(OBSERVATIONS), original.q_values(OBSERVATIONS))
    assert sorted(members(data)) == ["manifest.json", "weights.pt"]


def test_artifact_declares_recommendation_only() -> None:
    manifest = json.loads(members(serialize_policy(policy()))["manifest.json"])

    assert manifest["metadata"]["execution"] == "recommendation_only"


# ------------------------------------------------------------------------ compatibility


def test_another_version_is_incompatible() -> None:
    with pytest.raises(DQNCompatibilityError, match="version"):
        deserialize_policy(serialize_policy(policy()), expected_version="v2")


@pytest.mark.parametrize(
    ("field", "value"),
    [("observation_version", "adis-rl-observation-v2"), ("model_type", "autoencoder")],
)
def test_another_contract_is_incompatible(field: str, value: str) -> None:
    def edit(manifest: dict[str, Any]) -> None:
        manifest["metadata"][field] = value

    with pytest.raises(DQNCompatibilityError):
        deserialize_policy(edited_manifest(serialize_policy(policy()), edit), expected_version="v1")


def test_another_runtime_is_incompatible(monkeypatch: pytest.MonkeyPatch) -> None:
    data = serialize_policy(policy())
    installed = artifacts.runtime_versions()
    monkeypatch.setattr(
        artifacts, "runtime_versions", lambda: {**installed, "torch_version": "0.0.1"}
    )

    with pytest.raises(DQNCompatibilityError, match="torch_version"):
        deserialize_policy(data, expected_version="v1")


# ------------------------------------------------------------------------------ tampering


def test_changed_weights_fail_their_checksum() -> None:
    data = serialize_policy(policy())
    files = members(data)
    files["weights.pt"] = members(serialize_policy(policy(TINY.model_copy(update={"seed": 5}))))[
        "weights.pt"
    ]

    with pytest.raises(DQNArtifactError, match="checksum"):
        deserialize_policy(repack(files), expected_version="v1")


def test_weights_are_checked_before_they_are_loaded(monkeypatch: pytest.MonkeyPatch) -> None:
    files = members(serialize_policy(policy()))
    files["weights.pt"] = members(serialize_policy(policy(TINY.model_copy(update={"seed": 5}))))[
        "weights.pt"
    ]

    def never(*args: object) -> None:
        raise AssertionError("tampered weights reached the tensor loader")

    monkeypatch.setattr(artifacts, "load_weights", never)

    with pytest.raises(DQNArtifactError, match="weights checksum mismatch"):
        deserialize_policy(repack(files), expected_version="v1")


@pytest.mark.parametrize(
    "edit",
    [
        lambda manifest: manifest["metadata"].update(execution="execute"),
        lambda manifest: manifest["metadata"].update(actions=["isolate"] * 7),
        lambda manifest: manifest["metadata"]["parameters"].update(hidden_dims=[32]),
        lambda manifest: manifest.update(weights_sha256="0" * 64),
        lambda manifest: manifest.update(extra=True),
        lambda manifest: manifest.pop("metadata"),
    ],
    ids=["execute", "actions", "architecture", "checksum", "extra", "missing"],
)
def test_edited_manifests_are_refused(edit: Any) -> None:  # noqa: ANN401
    with pytest.raises(DQNArtifactError):
        deserialize_policy(edited_manifest(serialize_policy(policy()), edit), expected_version="v1")


def test_unexpected_members_and_bytes_are_refused() -> None:
    files = members(serialize_policy(policy()))

    for data in (
        repack({**files, "payload.py": b"print('x')"}),
        repack({"manifest.json": files["manifest.json"]}),
        b"not a zip",
        b"",
        b"x" * (MAX_ARTIFACT_BYTES + 1),
    ):
        with pytest.raises(DQNArtifactError):
            deserialize_policy(data, expected_version="v1")


# ------------------------------------------------------------------------------ validator


def entry(loaded: DQNPolicy, data: bytes, **overrides: Any) -> ModelVersion:  # noqa: ANN401
    now = datetime.now(UTC)
    name, version = loaded.metadata.model_name, loaded.metadata.model_version
    fields: dict[str, Any] = {
        "id": uuid4(),
        "model_type": "dqn",
        "model_name": name,
        "version": version,
        "artifact_path": f"dqn/{name}/{version}/artifact.bin",
        "artifact_bucket": "adis-models",
        "artifact_checksum": "0" * 64,
        "feature_schema_version": OBSERVATION_VERSION,
        "preprocessing_version": PREPROCESSING_VERSION,
        "training_dataset": {},
        "training_started_at": now,
        "training_completed_at": now,
        "metrics": {},
        "hyperparameters": loaded.metadata.parameters.model_dump(mode="json"),
        "metadata": {"artifact_metadata": loaded.metadata.model_dump(mode="json")},
        "status": ModelStatus.TRAINING,
        "is_active": False,
        "validated_at": None,
        "activated_at": None,
        "created_at": now,
        "updated_at": now,
    }
    fields.update(overrides)
    return ModelVersion(**fields)


def test_validator_accepts_a_matching_artifact() -> None:
    loaded = policy()
    data = serialize_policy(loaded)

    DQNValidator().validate(data, entry(loaded, data))


@pytest.mark.parametrize(
    "overrides",
    [
        {"model_type": "autoencoder"},
        {"feature_schema_version": "1.0"},
        {"preprocessing_version": "autoencoder-1.0"},
        {"version": "v2", "artifact_path": "dqn/dqn/v2/artifact.bin"},
    ],
)
def test_validator_refuses_incompatible_entries(overrides: dict[str, Any]) -> None:
    loaded = policy()
    data = serialize_policy(loaded)

    with pytest.raises(CompatibilityError):
        DQNValidator().validate(data, entry(loaded, data, **overrides))


def test_validator_refuses_registry_disagreement() -> None:
    loaded = policy()
    data = serialize_policy(loaded)
    other = TINY.model_copy(update={"gamma": 0.5}).model_dump(mode="json")
    cases: tuple[dict[str, Any], ...] = (
        {"model_name": "other", "artifact_path": "dqn/other/v1/artifact.bin"},
        {"hyperparameters": other},
        {"metadata": {}},
        {
            "metadata": {
                "artifact_metadata": {**loaded.metadata.model_dump(mode="json"), "model_name": "x"}
            }
        },
    )
    for overrides in cases:
        with pytest.raises(IntegrityError):
            DQNValidator().validate(data, entry(loaded, data, **overrides))


def test_validator_refuses_corrupt_bytes() -> None:
    loaded = policy()

    with pytest.raises(IntegrityError):
        DQNValidator().validate(b"corrupt", entry(loaded, b"corrupt"))
