"""Bounded tensor-only checkpoints; no serialized runtime modules or arbitrary objects."""

import io
import zipfile
from collections.abc import Mapping

import torch
from torch import Tensor

from packages.detection.errors import ArtifactCorruptError

MAX_WEIGHT_BYTES = 32 * 1024 * 1024


def copy_state(state: Mapping[str, Tensor]) -> dict[str, Tensor]:
    """Detach an independent CPU checkpoint so continued training cannot change it."""
    return {name: value.detach().cpu().clone().contiguous() for name, value in state.items()}


def dump_weights(state: Mapping[str, Tensor]) -> bytes:
    """Serialize a plain CPU state_dict only, for best checkpoints and model artifacts."""
    buffer = io.BytesIO()
    torch.save(copy_state(state), buffer)
    value = buffer.getvalue()
    if len(value) > MAX_WEIGHT_BYTES:
        raise ArtifactCorruptError("Autoencoder weights exceed the checkpoint size bound")
    return value


def load_weights(data: bytes, expected: Mapping[str, Tensor]) -> dict[str, Tensor]:
    """Use restricted weights_only loading and require exact finite float32 tensor shapes."""
    try:
        if not data or len(data) > MAX_WEIGHT_BYTES:
            raise ValueError("invalid checkpoint size")
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            members = archive.infolist()
            if len(members) > 128 or len({item.filename for item in members}) != len(members):
                raise ValueError("invalid checkpoint members")
            if sum(item.file_size for item in members) > MAX_WEIGHT_BYTES:
                raise ValueError("oversized expanded checkpoint")
        value: object = torch.load(io.BytesIO(data), map_location="cpu", weights_only=True)
        if not isinstance(value, dict) or set(value) != set(expected):
            raise ValueError("state keys differ from architecture")
        checked: dict[str, Tensor] = {}
        for name, template in expected.items():
            tensor = value[name]
            if (
                type(tensor) is not Tensor
                or tensor.dtype != torch.float32
                or tensor.layout != torch.strided
                or tensor.shape != template.shape
                or not torch.isfinite(tensor).all()
            ):
                raise ValueError("invalid tensor or architecture mismatch")
            checked[name] = tensor
        return checked
    except Exception:
        raise ArtifactCorruptError("invalid Autoencoder state_dict checkpoint") from None
