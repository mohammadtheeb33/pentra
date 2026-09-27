"""Versioned, integrity-checked artifacts and a minimal storage interface for Step 2.4.

Artifacts contain a JSON manifest and a skops estimator, never pickle. Loading refuses
unknown skops types and mismatched dependency versions. Checksums detect corruption,
not malicious replacement: deploy artifacts only from an operator-controlled store.
"""

import asyncio
import hashlib
import io
import os
import platform
import re
import tempfile
import zipfile
from importlib.metadata import version
from pathlib import Path
from typing import Annotated, Protocol, TypedDict

import skops.io as sio
from pydantic import BaseModel, ConfigDict, Field
from sklearn.ensemble import IsolationForest

from packages.detection.errors import (
    ArtifactCorruptError,
    ArtifactError,
    ArtifactMissingError,
    ArtifactStorageError,
    ModelVersionError,
    SchemaMismatchError,
)
from packages.detection.model import IsolationForestModel, ModelMetadata

MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
MAX_EXPANDED_BYTES = 256 * 1024 * 1024
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
# sklearn's compiled tree state is necessary for IsolationForest. This fixed, reviewed
# allowlist is never populated from artifact-controlled get_untrusted_types output.
_TRUSTED_SKOPS_TYPES = ("sklearn.tree._tree.Tree",)


def validate_model_version(model_version: str) -> None:
    """Reject paths, URLs and unsafe version names before any store operation."""
    if not _VERSION.fullmatch(model_version):
        raise ModelVersionError(
            "model version must be 1-64 alphanumeric, underscore or hyphen characters"
        )


class RuntimeVersions(TypedDict):
    """Pinned versions of the numeric and artifact runtime."""

    python_version: str
    sklearn_version: str
    numpy_version: str
    scipy_version: str
    skops_version: str


def runtime_versions() -> RuntimeVersions:
    """Dependency versions that must match when loading a trained sklearn estimator."""
    return {
        "python_version": platform.python_version(),
        "sklearn_version": version("scikit-learn"),
        "numpy_version": version("numpy"),
        "scipy_version": version("scipy"),
        "skops_version": version("skops"),
    }


class _Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    metadata: ModelMetadata
    estimator_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


def serialize_model(model: IsolationForestModel) -> bytes:
    """Serialize one fitted model and all preprocessing/model metadata as one bundle."""
    # Deliberately internal: the public inference API offers no estimator mutation.
    estimator = sio.dumps(model._estimator)
    manifest = _Manifest(
        metadata=model.metadata, estimator_sha256=hashlib.sha256(estimator).hexdigest()
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as bundle:
        bundle.writestr("manifest.json", manifest.model_dump_json())
        bundle.writestr("estimator.skops", estimator)
    data = buffer.getvalue()
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ArtifactError("model exceeds the supported artifact size")
    return data


def deserialize_model(data: bytes, *, expected_version: str) -> IsolationForestModel:
    """Load a bounded bundle, validating metadata before reconstructing the estimator."""
    validate_model_version(expected_version)
    try:
        if not data or len(data) > MAX_ARTIFACT_BYTES:
            raise ArtifactCorruptError("empty or oversized artifact")
        with zipfile.ZipFile(io.BytesIO(data)) as bundle:
            members = bundle.infolist()
            if sorted(m.filename for m in members) != ["estimator.skops", "manifest.json"]:
                raise ArtifactCorruptError("unexpected artifact members")
            if sum(m.file_size for m in members) > MAX_ARTIFACT_BYTES:
                raise ArtifactCorruptError("oversized expanded artifact")
            if bundle.getinfo("manifest.json").file_size > 1024 * 1024:
                raise ArtifactCorruptError("oversized manifest")
            manifest = _Manifest.model_validate_json(bundle.read("manifest.json"))
            metadata = manifest.metadata
            if metadata.model_version != expected_version:
                raise ModelVersionError("artifact does not match the requested model version")
            metadata.preprocessing.validate_compatibility()
            for field, installed in runtime_versions().items():
                if getattr(metadata, field) != installed:
                    raise ModelVersionError(f"artifact dependency mismatch: {field}")
            estimator_bytes = bundle.read("estimator.skops")
        if hashlib.sha256(estimator_bytes).hexdigest() != manifest.estimator_sha256:
            raise ArtifactCorruptError("estimator checksum mismatch")
        with zipfile.ZipFile(io.BytesIO(estimator_bytes)) as estimator_zip:
            if sum(m.file_size for m in estimator_zip.infolist()) > MAX_EXPANDED_BYTES:
                raise ArtifactCorruptError("oversized expanded estimator")
        if set(sio.get_untrusted_types(data=estimator_bytes)) - set(_TRUSTED_SKOPS_TYPES):
            raise ArtifactCorruptError("artifact contains untrusted estimator types")
        estimator = sio.loads(estimator_bytes, trusted=list(_TRUSTED_SKOPS_TYPES))
        if type(estimator) is not IsolationForest:
            raise ArtifactCorruptError("artifact is not an Isolation Forest")
        return IsolationForestModel(estimator, metadata)
    except (ArtifactError, SchemaMismatchError):
        raise
    except Exception:
        # Never leak payloads, paths or third-party exception text.
        raise ArtifactCorruptError("model artifact is invalid or incompatible") from None


class ArtifactStore(Protocol):
    """Only exact-version reads and immutable writes; no registry, aliases or public URLs."""

    async def read(self, model_version: str) -> bytes:
        """Read the requested version or raise a specific artifact error."""
        ...

    async def write(self, model_version: str, data: bytes) -> None:
        """Write a new version atomically; an existing version must never be replaced."""
        ...


class LocalArtifactStore:
    """Artifacts under the configured private directory (MODEL_LOCAL_CACHE).

    I/O runs off the event loop. Exclusive hard-link publication makes a whole bundle
    visible atomically and refuses concurrent overwrites. No model is read per event.
    Operators control directory ACLs on Windows; POSIX files are created owner-only.
    """

    def __init__(self, root: Path) -> None:
        self._root = root.resolve()

    def _path(self, model_version: str) -> Path:
        validate_model_version(model_version)
        path = self._root / f"{model_version}.adis"
        if path.resolve().parent != self._root or path.is_symlink():
            raise ArtifactStorageError("artifact path leaves the configured store")
        return path

    async def read(self, model_version: str) -> bytes:
        """Read one complete artifact, with an upper bound on memory use."""
        path = self._path(model_version)
        return await asyncio.to_thread(self._read, path)

    @staticmethod
    def _read(path: Path) -> bytes:
        try:
            with path.open("rb") as source:
                data = source.read(MAX_ARTIFACT_BYTES + 1)
            if len(data) > MAX_ARTIFACT_BYTES:
                raise ArtifactCorruptError("oversized artifact")
            return data
        except FileNotFoundError:
            raise ArtifactMissingError("requested model artifact is missing") from None
        except OSError:
            raise ArtifactStorageError("artifact store could not be read") from None

    async def write(self, model_version: str, data: bytes) -> None:
        """Validate and publish a new immutable version; interrupted writes are invisible."""
        path = self._path(model_version)
        await asyncio.to_thread(deserialize_model, data, expected_version=model_version)
        await asyncio.to_thread(self._write, path, data)

    def _write(self, path: Path, data: bytes) -> None:
        temporary: Path | None = None
        try:
            self._root.mkdir(parents=True, exist_ok=True, mode=0o700)
            with tempfile.NamedTemporaryFile(dir=self._root, delete=False) as staged:
                temporary = Path(staged.name)
                staged.write(data)
                staged.flush()
                os.fsync(staged.fileno())
            os.link(temporary, path)
        except FileExistsError:
            raise ArtifactStorageError(
                "model version already exists; choose a new version"
            ) from None
        except OSError:
            raise ArtifactStorageError("artifact store could not be written") from None
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)


async def load_model(store: ArtifactStore, model_version: str) -> IsolationForestModel:
    """Resolve one exact version; the caller owns and caches the resulting model."""
    validate_model_version(model_version)
    return await asyncio.to_thread(
        deserialize_model, await store.read(model_version), expected_version=model_version
    )
