"""Freeze manifests and the append-only locked-test ledger (plan §5).

A locked test may be read only for a candidate whose decisions are frozen: models
(artifact checksums), preprocessing, thresholds of every operating point and the fusion
calibration. The ledger records every read. A second read of the same frozen candidate
is refused; forcing it records the candidate as ``invalidated`` before reading, so its
numbers can never again be reported as an independent test.
"""

import hashlib
import json
import platform
import subprocess
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict

LEDGER_NAME: Final = "locked_test_ledger.jsonl"
LedgerStatus = Literal["read_started", "evaluated", "invalidated"]


class LockedTestError(RuntimeError):
    """The locked test may not be read (again) for this candidate."""


class Threshold(BaseModel):
    """One frozen operating point: flag ``score > t`` (strict) or ``score ≥ t``."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    threshold: float | None
    strict: bool


class FrozenDetector(BaseModel):
    """A detector's frozen identity and operating points."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    identity: str
    artifacts: dict[str, str]
    """Artifact file name → SHA-256 (empty for policy-only detectors)."""
    thresholds: dict[str, Threshold]


class FreezeManifest(BaseModel):
    """Every decision the locked test will be evaluated with."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    plan: str
    dataset_id: str
    dataset_manifest_sha256: str
    split_sha256: str
    git_commit: str
    git_dirty: bool
    runtime: dict[str, str]
    detectors: dict[str, FrozenDetector]
    fusion: dict[str, str | float | None]
    validation_report_sha256: str
    created_at: str


class LedgerEntry(BaseModel):
    """One line of the ledger."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    dataset_id: str
    freeze_sha256: str
    status: LedgerStatus
    at: str
    note: str = ""


def sha256_bytes(data: bytes) -> str:
    """SHA-256 of ``data``."""
    return hashlib.sha256(data).hexdigest()


def git_state(repository: Path) -> tuple[str, bool]:
    """The checked-out commit and whether the working tree has changes."""
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"],  # noqa: S607 - git from PATH
            cwd=repository,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        dirty = bool(
            subprocess.run(
                ["git", "status", "--porcelain"],  # noqa: S607 - git from PATH
                cwd=repository,
                capture_output=True,
                text=True,
                check=True,
            ).stdout.strip()
        )
    except (OSError, subprocess.CalledProcessError):
        return "unknown", True
    return commit, dirty


def runtime() -> dict[str, str]:
    """Interpreter and numeric library versions."""
    packages = ("numpy", "scipy", "scikit-learn", "torch", "skops", "pydantic")
    return {"python": platform.python_version(), **{name: version(name) for name in packages}}


def manifest_bytes(manifest: FreezeManifest) -> bytes:
    """Canonical bytes of a freeze manifest (its hash is the candidate's identity)."""
    return (json.dumps(manifest.model_dump(mode="json"), indent=2, sort_keys=True) + "\n").encode()


def write_manifest(path: Path, manifest: FreezeManifest) -> str:
    """Write a freeze manifest once; returns its SHA-256.

    Raises:
        LockedTestError: A manifest already exists at ``path`` (a frozen candidate is never
            replaced; a new candidate needs a new directory).
    """
    data = manifest_bytes(manifest)
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with path.open("xb") as handle:
            handle.write(data)
    except FileExistsError:
        raise LockedTestError("a freeze manifest already exists for this candidate") from None
    return sha256_bytes(data)


def read_manifest(path: Path) -> tuple[FreezeManifest, str]:
    """A freeze manifest and the SHA-256 of its bytes."""
    data = path.read_bytes()
    return FreezeManifest.model_validate_json(data), sha256_bytes(data)


def ledger(path: Path) -> list[LedgerEntry]:
    """Every ledger entry, oldest first (an absent ledger is empty)."""
    if not path.is_file():
        return []
    return [
        LedgerEntry.model_validate_json(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _append(path: Path, entry: LedgerEntry) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(entry.model_dump_json() + "\n")


def begin_read(
    path: Path, dataset_id: str, freeze_sha256: str, *, force: bool = False
) -> Literal["first", "invalidated"]:
    """Record the start of a locked-test read.

    Raises:
        LockedTestError: The candidate's test was already read and ``force`` is false.
    """
    previous = [
        entry
        for entry in ledger(path)
        if entry.dataset_id == dataset_id and entry.freeze_sha256 == freeze_sha256
    ]
    now = datetime.now(UTC).isoformat()
    status: Literal["first", "invalidated"] = "first"
    if previous:
        if not force:
            raise LockedTestError(
                "the locked test of this frozen candidate was already read; a new read "
                "would not be independent (use --force to read anyway and invalidate it)"
            )
        _append(
            path,
            LedgerEntry(
                dataset_id=dataset_id,
                freeze_sha256=freeze_sha256,
                status="invalidated",
                at=now,
                note="forced second read",
            ),
        )
        status = "invalidated"
    _append(
        path,
        LedgerEntry(
            dataset_id=dataset_id, freeze_sha256=freeze_sha256, status="read_started", at=now
        ),
    )
    return status


def complete_read(path: Path, dataset_id: str, freeze_sha256: str, note: str = "") -> None:
    """Record a completed locked-test evaluation."""
    _append(
        path,
        LedgerEntry(
            dataset_id=dataset_id,
            freeze_sha256=freeze_sha256,
            status="evaluated",
            at=datetime.now(UTC).isoformat(),
            note=note,
        ),
    )


def invalidated(path: Path, dataset_id: str, freeze_sha256: str) -> bool:
    """Whether the candidate was ever invalidated."""
    return any(
        entry.status == "invalidated"
        and entry.dataset_id == dataset_id
        and entry.freeze_sha256 == freeze_sha256
        for entry in ledger(path)
    )
