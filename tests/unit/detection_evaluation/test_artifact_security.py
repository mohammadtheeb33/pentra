"""Phase 7.5: the frozen Phase 7.2 lab artifacts load only when intact and as named.

Skipped until Step 7.2 has written its artifacts to ``ml/experiments/phase7/cache``.
"""

import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Final

import pytest

from ml.evaluation.detection.lab import AE_VERSION, IF_VERSION
from packages.autoencoder.artifacts import deserialize_model as load_autoencoder
from packages.detection.artifacts import deserialize_model as load_forest
from packages.detection.errors import ArtifactError

ROOT: Final = Path(__file__).resolve().parents[3] / "ml" / "experiments" / "phase7"
FREEZE: Final = ROOT / "detection" / "adis_lab_v1" / "freeze.json"
CACHE: Final = ROOT / "cache" / "adis_lab_v1"


def frozen(name: str) -> bytes:
    if not FREEZE.is_file() or not (CACHE / name).is_file():
        pytest.skip("the Phase 7.2 lab candidate has not been frozen on this machine")
    data = (CACHE / name).read_bytes()
    manifest = json.loads(FREEZE.read_text(encoding="utf-8"))
    expected = {
        file: digest
        for detector in manifest["detectors"].values()
        for file, digest in detector["artifacts"].items()
    }
    assert hashlib.sha256(data).hexdigest() == expected[name]
    return data


def rewritten(data: bytes, member: str, change: bytes | None = None) -> bytes:
    """The bundle with one member replaced (or one byte of it flipped)."""
    source = zipfile.ZipFile(io.BytesIO(data))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_STORED) as target:
        for item in source.infolist():
            content = source.read(item.filename)
            if item.filename == member:
                if change is None:
                    middle = len(content) // 2
                    content = (
                        content[:middle] + bytes([content[middle] ^ 0xFF]) + content[middle + 1 :]
                    )
                else:
                    content = change
            target.writestr(item.filename, content)
    return buffer.getvalue()


def test_the_frozen_artifacts_load_as_their_versions() -> None:
    assert (
        load_forest(frozen("forest.adis"), expected_version=IF_VERSION).metadata.model_version
        == IF_VERSION
    )
    assert (
        load_autoencoder(
            frozen("autoencoder.adis"), expected_version=AE_VERSION
        ).metadata.model_version
        == AE_VERSION
    )


@pytest.mark.parametrize(
    ("name", "member", "loader", "version"),
    [
        ("forest.adis", "estimator.skops", load_forest, IF_VERSION),
        ("autoencoder.adis", "weights.pt", load_autoencoder, AE_VERSION),
    ],
)
def test_a_flipped_byte_is_refused(name: str, member: str, loader: object, version: str) -> None:
    tampered = rewritten(frozen(name), member)
    with pytest.raises(ArtifactError):
        loader(tampered, expected_version=version)  # type: ignore[operator]


def test_another_version_name_is_refused() -> None:
    with pytest.raises(ArtifactError):
        load_forest(frozen("forest.adis"), expected_version="p7-lab-if-v2")
    with pytest.raises(ArtifactError):
        load_autoencoder(frozen("autoencoder.adis"), expected_version="../p7-lab-ae-v1")


def test_truncated_and_foreign_bytes_are_refused() -> None:
    data = frozen("forest.adis")
    for candidate in (data[: len(data) // 2], b"PK\x03\x04" + b"\x00" * 64, b""):
        with pytest.raises(ArtifactError):
            load_forest(candidate, expected_version=IF_VERSION)
