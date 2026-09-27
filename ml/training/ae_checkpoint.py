"""One run's best validation state_dict, published atomically without clobbering old runs."""

import os
import tempfile
from pathlib import Path

from torch import Tensor

from packages.autoencoder.weights import MAX_WEIGHT_BYTES, dump_weights, load_weights
from packages.detection.errors import ArtifactStorageError


class BestCheckpoint:
    """Own a newly created checkpoint path; updates are allowed only after its first save."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._created = False

    def save(self, state: dict[str, Tensor]) -> None:
        """Copy CPU tensors and atomically save; the first publication is create-only."""
        data = dump_weights(state)
        temporary: Path | None = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            with tempfile.NamedTemporaryFile(dir=self.path.parent, delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            if self._created:
                os.replace(temporary, self.path)
            else:
                os.link(temporary, self.path)
                self._created = True
        except OSError:
            raise ArtifactStorageError(
                "best checkpoint cannot be written or already exists"
            ) from None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def restore(self, expected: dict[str, Tensor]) -> dict[str, Tensor]:
        """Restore the saved best weights, never references to the last epoch's tensors."""
        try:
            with self.path.open("rb") as stream:
                data = stream.read(MAX_WEIGHT_BYTES + 1)
        except OSError:
            raise ArtifactStorageError("best checkpoint cannot be read") from None
        return load_weights(data, expected)
