"""Deterministic split assignment and split manifests (assignment only, nothing fitted).

Each function returns, per partition, the row indices into the dataset it was given, and
a manifest that records how many rows of each class and family each partition holds, the
SHA-256 of its row identifiers and the exact-duplicate overlap between partitions.
"""

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict

from ml.datasets.benchmarks.common import TabularDataset, binary_counts, counts, row_digests

SPLIT_VERSION: Final = "split-v1"
SEED: Final = 20261005
"""The seed frozen by the evaluation plan for every seeded split."""


class PartitionSummary(BaseModel):
    """One partition: size, classes, families, sources and the hash of its row ids."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    rows: int
    binary_counts: dict[str, int]
    family_counts: dict[str, int]
    source_counts: dict[str, int]
    row_ids_sha256: str
    use: str


class SplitManifest(BaseModel):
    """How a dataset was split, and the evidence that the split separates what it must."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    split_version: str = SPLIT_VERSION
    dataset_id: str
    method: str
    seed: int | None
    partitions: dict[str, PartitionSummary]
    excluded: dict[str, int]
    duplicate_overlap: dict[str, int]
    """Rows of the later partition whose exact feature twin is in the earlier one."""
    controls: dict[str, str]
    split_sha256: str


@dataclass(frozen=True, slots=True)
class Split:
    """Row indices per partition and the manifest describing them."""

    indices: dict[str, NDArray[np.int64]]
    manifest: SplitManifest


def ids_sha256(ids: Sequence[str] | NDArray[np.int64]) -> str:
    """SHA-256 of a partition's row identifiers in partition order."""
    digest = hashlib.sha256()
    if isinstance(ids, np.ndarray):
        digest.update(np.ascontiguousarray(ids, dtype="<i8").tobytes())
    else:
        for value in ids:
            digest.update(value.encode())
            digest.update(b"\n")
    return digest.hexdigest()


def summarize(dataset: TabularDataset, use: str) -> PartitionSummary:
    """Summary of a partition given as its own dataset."""
    return PartitionSummary(
        rows=len(dataset),
        binary_counts=binary_counts(dataset.binary),
        family_counts=counts(dataset.family.tolist()),
        source_counts=counts(dataset.sources[int(index)] for index in dataset.source),
        row_ids_sha256=ids_sha256(dataset.row_ids()),
        use=use,
    )


def overlap(earlier: NDArray[np.bytes_], later: NDArray[np.bytes_]) -> int:
    """Rows of ``later`` whose feature digest occurs in ``earlier``."""
    return int(np.count_nonzero(np.isin(later, earlier)))


def grouped_sample(
    groups: NDArray[np.int64],
    strata: NDArray[np.int64],
    fraction: float,
    seed: int,
) -> NDArray[np.bool_]:
    """Pick whole groups, per stratum, until ``fraction`` of the stratum's rows is reached.

    A group's stratum is the stratum of its first row. Groups are visited in a seeded
    random order; the result is deterministic for a given input order and seed.
    """
    if not 0 < fraction < 1:
        raise ValueError("fraction must be in (0, 1)")
    rng = np.random.default_rng(seed)
    group_ids, first, sizes = np.unique(groups, return_index=True, return_counts=True)
    group_strata = strata[first]
    chosen = np.zeros(len(group_ids), dtype=np.bool_)
    for stratum in np.unique(group_strata):
        members = np.flatnonzero(group_strata == stratum)
        target = fraction * sizes[members].sum()
        taken = 0
        for member in rng.permutation(members):
            if taken >= target:
                break
            chosen[member] = True
            taken += int(sizes[member])
    lookup = dict(zip(group_ids.tolist(), chosen.tolist(), strict=True))
    return np.asarray([lookup[value] for value in groups.tolist()], dtype=np.bool_)


def group_ids(digests: NDArray[np.bytes_]) -> NDArray[np.int64]:
    """One integer per distinct feature row (exact-duplicate groups)."""
    _, inverse = np.unique(digests, return_inverse=True)
    return inverse.astype(np.int64)


def finish(
    dataset_id: str,
    method: str,
    seed: int | None,
    partitions: Mapping[str, tuple[TabularDataset, str]],
    excluded: Mapping[str, int],
    duplicate_overlap: Mapping[str, int],
    controls: Mapping[str, str],
) -> SplitManifest:
    """Build a manifest; ``split_sha256`` binds the method, seed and every partition."""
    summaries = {name: summarize(data, use) for name, (data, use) in partitions.items()}
    binding = hashlib.sha256()
    for part in (SPLIT_VERSION, dataset_id, method, str(seed)):
        binding.update(part.encode())
        binding.update(b"\x1f")
    for name, summary in summaries.items():
        binding.update(f"{name}:{summary.row_ids_sha256}\n".encode())
    return SplitManifest(
        dataset_id=dataset_id,
        method=method,
        seed=seed,
        partitions=summaries,
        excluded=dict(excluded),
        duplicate_overlap=dict(duplicate_overlap),
        controls=dict(controls),
        split_sha256=binding.hexdigest(),
    )


def split_nsl_kdd(
    train: TabularDataset, test: TabularDataset, *, seed: int = SEED, fraction: float = 0.2
) -> Split:
    """FIT (normal rows of KDDTrain+ minus VAL), VAL (grouped stratified 20 %), TEST.

    Exact-duplicate feature groups go to FIT or VAL as a whole; strata are the
    normalized families. KDDTest+ is the official file, unaltered.
    """
    digests = row_digests(train)
    groups = group_ids(digests)
    _, strata = np.unique(train.family, return_inverse=True)
    validation = grouped_sample(groups, strata.astype(np.int64), fraction, seed)
    fit_all = ~validation
    fit = fit_all & (train.binary == 0)
    indices = {
        "FIT": np.flatnonzero(fit).astype(np.int64),
        "VAL": np.flatnonzero(validation).astype(np.int64),
        "TEST": np.arange(len(test), dtype=np.int64),
    }
    test_digests = row_digests(test)
    manifest = finish(
        "nsl_kdd",
        "grouped-stratified-holdout+official-test",
        seed,
        {
            "FIT": (train.take(fit), "fit of detectors and preprocessing (normal rows only)"),
            "FIT_UNUSED_ATTACKS": (
                train.take(fit_all & (train.binary == 1)),
                "KDDTrain+ attack rows outside VAL; never used",
            ),
            "VAL": (train.take(validation), "operating points"),
            "TEST": (test, "locked test, read once"),
        },
        excluded={},
        duplicate_overlap={
            "FIT_ALL->VAL": overlap(digests[fit_all], digests[validation]),
            "FIT->TEST": overlap(digests[fit], test_digests),
            "TRAIN_FILE->TEST": overlap(digests, test_digests),
            "VAL->TEST": overlap(digests[validation], test_digests),
        },
        controls={
            "temporal": "UNVERIFIED: NSL-KDD has no timestamps",
            "session": "UNVERIFIED: NSL-KDD has no session or host identifiers",
            "duplicates": "exact-duplicate feature groups never span FIT and VAL",
            "labels_in_features": "labels and difficulty are separate arrays",
        },
    )
    return Split(indices, manifest)


def split_cicids2017(
    monday: TabularDataset,
    validation: TabularDataset,
    test: TabularDataset,
    *,
    excluded: Mapping[str, int],
    digests: tuple[NDArray[np.bytes_], NDArray[np.bytes_], NDArray[np.bytes_]] | None = None,
    seed: int = SEED,
    fraction: float = 0.1,
) -> Split:
    """FIT/CAL from Monday by duplicate group, VAL = Tuesday+Wednesday, TEST = Thu+Fri.

    The inputs are already cleaned. ``digests`` (Monday, validation, test) may be given
    when the feature matrices were released to bound memory; the summaries need only the
    labels and row ids. Monday must be entirely benign; that is checked, not assumed.

    Raises:
        ValueError: Monday contains a malicious row.
    """
    if np.any(monday.binary != 0):
        raise ValueError("Monday is expected to be benign; the fit partition would hold attacks")
    if digests is None:
        digests = (row_digests(monday), row_digests(validation), row_digests(test))
    monday_digests, validation_digests, test_digests = digests
    if (len(monday_digests), len(validation_digests), len(test_digests)) != (
        len(monday),
        len(validation),
        len(test),
    ):
        raise ValueError("digests disagree with the partitions")
    calibration = grouped_sample(
        group_ids(monday_digests), np.zeros(len(monday), dtype=np.int64), fraction, seed
    )
    fit = ~calibration
    indices = {
        "FIT": np.flatnonzero(fit).astype(np.int64),
        "CAL": np.flatnonzero(calibration).astype(np.int64),
        "VAL": np.arange(len(validation), dtype=np.int64),
        "TEST": np.arange(len(test), dtype=np.int64),
    }
    manifest = finish(
        "cicids2017",
        "day-temporal: monday(fit/cal) | tuesday+wednesday(val) | thursday+friday(test)",
        seed,
        {
            "FIT": (monday.take(fit), "fit of detectors and preprocessing"),
            "CAL": (monday.take(calibration), "autoencoder checkpoint selection and threshold"),
            "VAL": (validation, "operating points"),
            "TEST": (test, "locked test, read once"),
        },
        excluded=excluded,
        duplicate_overlap={
            "FIT->CAL": overlap(monday_digests[fit], monday_digests[calibration]),
            "FIT->VAL": overlap(monday_digests[fit], validation_digests),
            "FIT->TEST": overlap(monday_digests[fit], test_digests),
            "VAL->TEST": overlap(validation_digests, test_digests),
        },
        controls={
            "temporal": "day boundary: fit Monday, validation Tuesday-Wednesday, test "
            "Thursday-Friday; row order within a day is unknown",
            "session": "UNVERIFIED: this edition has no flow, session or address ids",
            "duplicates": "exact-duplicate groups never span FIT and CAL; later days may "
            "repeat earlier flows (reported as overlap)",
            "labels_in_features": "the label is a separate array",
        },
    )
    return Split(indices, manifest)
