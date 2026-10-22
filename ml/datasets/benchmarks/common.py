"""Shared table, checksum and manifest contracts of the evaluation datasets."""

import hashlib
import math
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Final, Literal

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict, Field

DatasetId = Literal["adis_lab_v1", "adis_lab_v2", "nsl_kdd", "cicids2017", "cse_cic_ids2018"]
Sha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
BINARY_NAMES: Final = ("benign", "malicious")
_CHUNK: Final = 1 << 20


class DatasetError(ValueError):
    """A dataset file does not have the documented format (the message quotes no value)."""


def sha256_file(path: Path) -> str:
    """SHA-256 of a file's bytes, streamed."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_text(lines: Iterable[str]) -> str:
    """SHA-256 of newline-terminated UTF-8 lines."""
    digest = hashlib.sha256()
    for line in lines:
        digest.update(line.encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class TabularDataset:
    """Parsed rows of a tabular dataset: features apart from labels and metadata.

    ``numeric`` and ``categorical`` are the only candidate model inputs. Labels
    (``labels``, ``binary``, ``family``) and ``metadata`` (for example NSL-KDD's
    difficulty) are kept in separate arrays so that no caller can pass them to a model by
    slicing a matrix. ``source`` indexes ``sources`` (file names) and ``row`` is the 1-based
    data row inside that file (the header is not counted): together they identify a row.
    """

    dataset_id: DatasetId
    sources: tuple[str, ...]
    feature_names: tuple[str, ...]
    numeric: NDArray[np.float64]
    categorical_names: tuple[str, ...]
    categorical: NDArray[np.str_]
    labels: NDArray[np.str_]
    binary: NDArray[np.int8]
    family: NDArray[np.str_]
    source: NDArray[np.int16]
    row: NDArray[np.int64]
    metadata: Mapping[str, NDArray[np.float64]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        count = len(self.labels)
        shapes = (
            self.numeric.shape == (count, len(self.feature_names)),
            self.categorical.shape == (count, len(self.categorical_names)),
            *(len(array) == count for array in (self.binary, self.family, self.source, self.row)),
            all(len(values) == count for values in self.metadata.values()),
        )
        if not all(shapes):
            raise DatasetError("dataset arrays disagree on the row count")

    def __len__(self) -> int:
        return len(self.labels)

    def row_ids(self) -> NDArray[np.int64]:
        """Stable row identifiers: ``source * 10**8 + row``."""
        return self.source.astype(np.int64) * 100_000_000 + self.row

    def take(self, mask: NDArray[np.bool_] | NDArray[np.int64]) -> "TabularDataset":
        """The rows selected by a boolean mask or an index array, in that order."""
        return TabularDataset(
            dataset_id=self.dataset_id,
            sources=self.sources,
            feature_names=self.feature_names,
            numeric=self.numeric[mask],
            categorical_names=self.categorical_names,
            categorical=self.categorical[mask],
            labels=self.labels[mask],
            binary=self.binary[mask],
            family=self.family[mask],
            source=self.source[mask],
            row=self.row[mask],
            metadata={name: values[mask] for name, values in self.metadata.items()},
        )


def concatenate(parts: Sequence[TabularDataset]) -> TabularDataset:
    """Rows of ``parts`` in order; every part must share the schema and source list."""
    if not parts:
        raise DatasetError("nothing to concatenate")
    first = parts[0]
    for part in parts[1:]:
        if (
            part.dataset_id != first.dataset_id
            or part.sources != first.sources
            or part.feature_names != first.feature_names
            or part.categorical_names != first.categorical_names
            or set(part.metadata) != set(first.metadata)
        ):
            raise DatasetError("parts have different schemas")
    return TabularDataset(
        dataset_id=first.dataset_id,
        sources=first.sources,
        feature_names=first.feature_names,
        numeric=np.concatenate([p.numeric for p in parts]),
        categorical_names=first.categorical_names,
        categorical=np.concatenate([p.categorical for p in parts]),
        labels=np.concatenate([p.labels for p in parts]),
        binary=np.concatenate([p.binary for p in parts]),
        family=np.concatenate([p.family for p in parts]),
        source=np.concatenate([p.source for p in parts]),
        row=np.concatenate([p.row for p in parts]),
        metadata={
            name: np.concatenate([p.metadata[name] for p in parts]) for name in first.metadata
        },
    )


def normalized_sha256(dataset: TabularDataset) -> str:
    """Deterministic fingerprint of the normalized table (schema, values, labels, ids).

    Values are hashed as little-endian float64 in row-major order, strings as UTF-8, so
    the fingerprint depends only on content, never on the platform or on object ids.
    """
    digest = hashlib.sha256()

    def text(values: Iterable[str]) -> None:
        for value in values:
            digest.update(value.encode("utf-8"))
            digest.update(b"\x1f")
        digest.update(b"\x1e")

    text([dataset.dataset_id, *dataset.sources])
    text(dataset.feature_names)
    text(dataset.categorical_names)
    digest.update(np.ascontiguousarray(dataset.numeric, dtype="<f8").tobytes())
    for column in range(dataset.categorical.shape[1]):
        text(dataset.categorical[:, column].tolist())
    text(dataset.labels.tolist())
    text(dataset.family.tolist())
    digest.update(np.ascontiguousarray(dataset.binary, dtype="<i1").tobytes())
    digest.update(np.ascontiguousarray(dataset.source, dtype="<i2").tobytes())
    digest.update(np.ascontiguousarray(dataset.row, dtype="<i8").tobytes())
    for name in sorted(dataset.metadata):
        text([name])
        digest.update(np.ascontiguousarray(dataset.metadata[name], dtype="<f8").tobytes())
    return digest.hexdigest()


def row_digests(dataset: TabularDataset) -> NDArray[np.bytes_]:
    """A 16-byte digest of each row's model inputs (numeric and categorical, no labels).

    Equal digests mean identical feature rows; they group exact duplicates.
    """
    numeric = np.ascontiguousarray(dataset.numeric, dtype="<f8")
    # -0.0 and 0.0 are the same input; every NaN is the same missing value.
    numeric = np.where(numeric == 0, 0.0, numeric)
    numeric = np.where(np.isnan(numeric), np.nan, numeric)
    raw = numeric.view(np.uint8).reshape(len(dataset), numeric.shape[1] * 8)
    categorical = dataset.categorical
    digests = np.empty(len(dataset), dtype="S16")
    for index in range(len(dataset)):
        hasher = hashlib.blake2b(raw[index].tobytes(), digest_size=16)
        if categorical.shape[1]:
            hasher.update("\x1f".join(categorical[index].tolist()).encode("utf-8"))
        digests[index] = hasher.digest()
    return digests


class FileManifest(BaseModel):
    """One source file: its name relative to the dataset root, size, checksum and rows."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    name: str
    size_bytes: Annotated[int, Field(ge=0)]
    sha256: Sha256
    data_rows: Annotated[int, Field(ge=0)]


class TimeSpan(BaseModel):
    """The dataset's event-time span, or why it has none."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    available: bool
    start: str | None = None
    end: str | None = None
    note: str


class DatasetManifest(BaseModel):
    """What was ingested, from where, and what it contained (deterministic content)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    dataset_id: DatasetId
    title: str
    edition: str
    source_identifier: str
    origin_note: str
    parser_version: str
    label_map_version: str
    files: tuple[FileManifest, ...]
    data_rows: int
    feature_names: tuple[str, ...]
    categorical_names: tuple[str, ...]
    metadata_columns: tuple[str, ...]
    label_vocabulary: dict[str, int]
    binary_counts: dict[str, int]
    family_counts: dict[str, int]
    time_span: TimeSpan
    normalized_sha256: Sha256
    caveats: tuple[str, ...]
    details: dict[str, str | int | float | None] = Field(default_factory=dict)


def counts(values: Iterable[str]) -> dict[str, int]:
    """Occurrences of each value, sorted by value."""
    tally: dict[str, int] = {}
    for value in values:
        tally[value] = tally.get(value, 0) + 1
    return dict(sorted(tally.items()))


def binary_counts(binary: NDArray[np.int8]) -> dict[str, int]:
    """Benign and malicious row counts."""
    malicious = int(np.count_nonzero(binary == 1))
    return {"benign": len(binary) - malicious, "malicious": malicious}


def finite_or_none(value: float) -> float | None:
    """``value`` when finite (JSON cannot hold NaN or infinity)."""
    return value if math.isfinite(value) else None
