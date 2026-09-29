"""The DQN artifact: a JSON manifest plus a tensor-only state_dict, checksummed.

The registry stores these bytes; its own whole-artifact SHA-256 is checked before this
loader runs. The loader then checks the manifest (format, contract, requested version,
installed runtimes) and the weights' own SHA-256 before restricted tensor loading.
"""

import hashlib
import io
import json
import platform
import zipfile
from typing import Annotated, TypedDict

import numpy as np
import torch
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from packages.dqn.contract import OBSERVATION_VERSION
from packages.dqn.errors import DQNArtifactError, DQNCompatibilityError, DQNError
from packages.dqn.metadata import DQNMetadata
from packages.dqn.network import QNetwork
from packages.dqn.policy import DQNPolicy
from packages.dqn.weights import MAX_WEIGHT_BYTES, load_weights

MAX_MANIFEST_BYTES = 256 * 1024
MAX_ARTIFACT_BYTES = MAX_WEIGHT_BYTES + MAX_MANIFEST_BYTES + 64 * 1024


class RuntimeVersions(TypedDict):
    """Installed numeric runtimes; an artifact loads only on the same versions."""

    torch_version: str
    numpy_version: str
    python_version: str


def runtime_versions() -> RuntimeVersions:
    """The installed runtimes (local CPU/CUDA build suffixes ignored)."""
    return {
        "torch_version": torch.__version__.split("+")[0],
        "numpy_version": np.__version__,
        "python_version": platform.python_version(),
    }


class _Manifest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    metadata: DQNMetadata
    weights_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


def serialize_policy(policy: DQNPolicy) -> bytes:
    """Package a policy's manifest and CPU weights.

    Raises:
        DQNArtifactError: The artifact would exceed its size bound.
    """
    manifest = _Manifest(metadata=policy.metadata, weights_sha256=policy.weights_sha256)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr(zipfile.ZipInfo("manifest.json"), manifest.model_dump_json())
        archive.writestr(zipfile.ZipInfo("weights.pt"), policy.weights)
    data = buffer.getvalue()
    if len(data) > MAX_ARTIFACT_BYTES:
        raise DQNArtifactError("DQN artifact exceeds the size bound")
    return data


def _check_compatibility(raw: bytes, expected_version: str) -> None:
    try:
        document = json.loads(raw)
        metadata = document["metadata"]
        declared = (
            metadata["artifact_format_version"],
            metadata["model_type"],
            metadata["observation_version"],
            metadata["model_version"],
        )
    except (ValueError, KeyError, TypeError):
        raise DQNArtifactError("DQN manifest is malformed") from None
    if declared[:3] != (1, "dqn", OBSERVATION_VERSION):
        raise DQNCompatibilityError("DQN artifact targets another format or observation contract")
    if declared[3] != expected_version:
        raise DQNCompatibilityError("DQN artifact version does not match the request")
    for field, installed in runtime_versions().items():
        if metadata.get(field) != installed:
            raise DQNCompatibilityError(f"DQN dependency mismatch: {field}")


def deserialize_policy(data: bytes, *, expected_version: str) -> DQNPolicy:
    """Validate and load a DQN artifact on the device its parameters name.

    Raises:
        DQNCompatibilityError: Another format, contract, version or runtime.
        DQNArtifactError: Malformed, oversized or failing its checksums.
    """
    try:
        if not data or len(data) > MAX_ARTIFACT_BYTES:
            raise DQNArtifactError("empty or oversized DQN artifact")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if sorted(item.filename for item in members) != ["manifest.json", "weights.pt"]:
                raise DQNArtifactError("unexpected DQN artifact members")
            if (
                archive.getinfo("manifest.json").file_size > MAX_MANIFEST_BYTES
                or archive.getinfo("weights.pt").file_size > MAX_WEIGHT_BYTES
            ):
                raise DQNArtifactError("oversized expanded DQN artifact")
            raw = archive.read("manifest.json")
            _check_compatibility(raw, expected_version)
            manifest = _Manifest.model_validate_json(raw)
            weights = archive.read("weights.pt")
        if hashlib.sha256(weights).hexdigest() != manifest.weights_sha256:
            raise DQNArtifactError("DQN weights checksum mismatch")
        network = QNetwork(manifest.metadata.parameters)
        network.load_state_dict(load_weights(weights, network.state_dict()), strict=True)
        policy = DQNPolicy(network, manifest.metadata)
    except DQNError:
        raise
    except (ValidationError, zipfile.BadZipFile, ValueError, OSError, RuntimeError):
        raise DQNArtifactError("invalid DQN artifact or manifest") from None
    if policy.weights_sha256 != manifest.weights_sha256:
        raise DQNArtifactError("DQN weights do not reproduce their checksum")
    return policy
