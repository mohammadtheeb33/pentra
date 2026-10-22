"""Versioned manifest and state_dict bundle using the existing registry integrity boundary."""

import hashlib
import io
import platform
import zipfile
from typing import Annotated, TypedDict

import numpy as np
import torch
from pydantic import BaseModel, ConfigDict, Field

from packages.autoencoder.metadata import AEMetadata
from packages.autoencoder.model import AutoencoderModel
from packages.autoencoder.network import DenseAutoencoder
from packages.autoencoder.weights import MAX_WEIGHT_BYTES, dump_weights, load_weights
from packages.detection.artifacts import validate_model_version
from packages.detection.errors import (
    ArtifactCorruptError,
    ArtifactError,
    ModelVersionError,
    SchemaMismatchError,
)


class RuntimeVersions(TypedDict):
    """Pinned numeric runtime; local CPU/CUDA build suffixes do not alter tensor format."""

    torch_version: str
    numpy_version: str
    python_version: str


def runtime_versions() -> RuntimeVersions:
    """Record installed runtimes, requiring matching versions at artifact load."""
    return {
        "torch_version": torch.__version__.split("+")[0],
        "numpy_version": np.__version__,
        "python_version": platform.python_version(),
    }


class _Manifest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")
    metadata: AEMetadata
    weights_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


def serialize_model(model: AutoencoderModel) -> bytes:
    """Package JSON scaler/architecture/calibration with independent CPU state_dict bytes."""
    weights = dump_weights(model._network.state_dict())
    manifest = _Manifest(
        metadata=model.metadata, weights_sha256=hashlib.sha256(weights).hexdigest()
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as archive:
        archive.writestr("manifest.json", manifest.model_dump_json())
        archive.writestr("weights.pt", weights)
    data = buffer.getvalue()
    if len(data) > MAX_WEIGHT_BYTES + 1024 * 1024:
        raise ArtifactCorruptError("Autoencoder artifact exceeds the size bound")
    return data


def deserialize_model(
    data: bytes, *, expected_version: str, device: str = "cpu", batch_size: int = 256
) -> AutoencoderModel:
    """Validate manifest and checksums before restricted CPU tensor loading and device move."""
    validate_model_version(expected_version)
    try:
        if not data or len(data) > MAX_WEIGHT_BYTES + 1024 * 1024:
            raise ArtifactCorruptError("empty or oversized Autoencoder artifact")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if sorted(item.filename for item in members) != ["manifest.json", "weights.pt"]:
                raise ArtifactCorruptError("unexpected Autoencoder artifact members")
            if (
                archive.getinfo("manifest.json").file_size > 1024 * 1024
                or archive.getinfo("weights.pt").file_size > MAX_WEIGHT_BYTES
            ):
                raise ArtifactCorruptError("oversized expanded Autoencoder artifact")
            manifest = _Manifest.model_validate_json(archive.read("manifest.json"))
            metadata = manifest.metadata
            if metadata.model_version != expected_version:
                raise ModelVersionError("Autoencoder artifact version does not match request")
            metadata.preprocessing.validate_compatibility()
            for field, installed in runtime_versions().items():
                if getattr(metadata, field) != installed:
                    raise ModelVersionError(f"Autoencoder dependency mismatch: {field}")
            weights = archive.read("weights.pt")
        if hashlib.sha256(weights).hexdigest() != manifest.weights_sha256:
            raise ArtifactCorruptError("Autoencoder state_dict checksum mismatch")
        network = DenseAutoencoder(metadata.parameters, width=metadata.input_dim)
        network.load_state_dict(load_weights(weights, network.state_dict()), strict=True)
    except (ArtifactError, SchemaMismatchError):
        raise
    except Exception:
        raise ArtifactCorruptError("invalid Autoencoder artifact or metadata") from None
    return AutoencoderModel(network, metadata, device=device, batch_size=batch_size)
