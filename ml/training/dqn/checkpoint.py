"""A training run's resumable state, stored atomically in its own directory.

The file holds tensors and plain values only and is read back with PyTorch's restricted
``weights_only`` loader. A new run never replaces an existing checkpoint; continuing
one must be requested explicitly (``resume=True``), and the trainer then refuses a
checkpoint written for other hyperparameters, another environment or another model.
"""

import io
import os
import tempfile
from pathlib import Path
from typing import Any

import torch

from packages.dqn.errors import DQNArtifactError

CHECKPOINT_FORMAT = "adis-dqn-checkpoint-v1"
CHECKPOINT_NAME = "checkpoint.pt"


class TrainingCheckpoint:
    """``directory/checkpoint.pt`` for one training run."""

    def __init__(self, directory: Path, *, resume: bool) -> None:
        self.path = directory / CHECKPOINT_NAME
        if resume and not self.path.is_file():
            raise DQNArtifactError("there is no checkpoint to resume")
        if not resume and self.path.exists():
            raise DQNArtifactError("a checkpoint already exists: resume it or use a new directory")
        self.resume = resume

    def save(self, payload: dict[str, Any]) -> None:
        """Write ``payload`` atomically (temporary file, fsync, rename).

        Raises:
            DQNArtifactError: The checkpoint cannot be written.
        """
        buffer = io.BytesIO()
        torch.save({"format": CHECKPOINT_FORMAT, **payload}, buffer)
        temporary: Path | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(buffer.getvalue())
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, self.path)
            temporary = None
        except OSError:
            raise DQNArtifactError("the training checkpoint cannot be written") from None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def load(self, *, max_bytes: int) -> dict[str, Any]:
        """Read the checkpoint with restricted loading.

        Raises:
            DQNArtifactError: Unreadable, oversized, or not a DQN checkpoint.
        """
        try:
            with self.path.open("rb") as stream:
                data = stream.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError("oversized checkpoint")
            value: object = torch.load(io.BytesIO(data), map_location="cpu", weights_only=True)
        except Exception:
            raise DQNArtifactError("the training checkpoint cannot be read") from None
        if not isinstance(value, dict) or value.get("format") != CHECKPOINT_FORMAT:
            raise DQNArtifactError("not a DQN training checkpoint")
        return value
