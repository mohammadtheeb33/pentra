"""Data-quality audit: measures the rows as they are, changes nothing, fits nothing."""

from collections.abc import Callable, Mapping, Sequence
from typing import Final, Literal

import numpy as np
from numpy.typing import NDArray
from pydantic import BaseModel, ConfigDict

from ml.datasets.benchmarks.common import (
    TabularDataset,
    binary_counts,
    counts,
    finite_or_none,
    row_digests,
)

AUDIT_VERSION: Final = "quality-audit-v1"


class ColumnQuality(BaseModel):
    """One numeric column: missing and infinite values, sign, range and type."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    name: str
    kind: Literal["integer", "real", "categorical"]
    missing: int
    positive_infinite: int
    negative_infinite: int
    negative: int
    minimum: float | None
    maximum: float | None
    constant: bool
    distinct: int | None = None


class DuplicateSummary(BaseModel):
    """Exact duplicates among feature rows (labels excluded from the comparison)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    feature_duplicate_rows: int
    """Rows whose feature values equal an earlier row's."""
    exact_duplicate_rows: int
    """Rows whose features *and* original label equal an earlier row's."""
    conflicting_label_groups: int
    """Groups of identical feature rows carrying more than one normalized class."""
    conflicting_label_rows: int


class QualityReport(BaseModel):
    """The audit of one dataset (or one partition of it)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    audit_version: str = AUDIT_VERSION
    dataset_id: str
    scope: str
    rows: int
    columns: tuple[ColumnQuality, ...]
    rows_with_missing: int
    rows_with_infinite: int
    duplicates: DuplicateSummary
    binary_counts: dict[str, int]
    family_counts: dict[str, int]
    label_counts: dict[str, int]
    imbalance_ratio: float | None
    """Majority over minority binary class (None when a class is absent)."""
    impossible_values: dict[str, int]
    timestamp_note: str


ImpossibleRule = Callable[[TabularDataset], NDArray[np.bool_]]


def _column_quality(name: str, values: NDArray[np.float64]) -> ColumnQuality:
    finite = values[np.isfinite(values)]
    integral = bool(finite.size == 0 or np.all(finite == np.round(finite)))
    return ColumnQuality(
        name=name,
        kind="integer" if integral else "real",
        missing=int(np.count_nonzero(np.isnan(values))),
        positive_infinite=int(np.count_nonzero(values == np.inf)),
        negative_infinite=int(np.count_nonzero(values == -np.inf)),
        negative=int(np.count_nonzero(finite < 0)),
        minimum=finite_or_none(float(finite.min())) if finite.size else None,
        maximum=finite_or_none(float(finite.max())) if finite.size else None,
        constant=bool(
            finite.size == values.size and (finite.size == 0 or finite.min() == finite.max())
        ),
    )


def duplicates(
    dataset: TabularDataset, digests: NDArray[np.bytes_] | None = None
) -> DuplicateSummary:
    """Count duplicate and label-conflicting feature rows (labels never join the digest)."""
    digests = row_digests(dataset) if digests is None else digests
    if not len(digests):
        return DuplicateSummary(
            feature_duplicate_rows=0,
            exact_duplicate_rows=0,
            conflicting_label_groups=0,
            conflicting_label_rows=0,
        )
    _, inverse, group_sizes = np.unique(digests, return_inverse=True, return_counts=True)
    feature_duplicates = int(len(digests) - len(group_sizes))
    _, label_codes = np.unique(dataset.labels, return_inverse=True)
    pairs = inverse.astype(np.int64) * (int(label_codes.max()) + 1) + label_codes
    exact_duplicates = int(len(pairs) - len(np.unique(pairs)))
    classes = np.zeros((len(group_sizes), 2), dtype=np.int64)
    np.add.at(classes, (inverse, dataset.binary.astype(np.int64)), 1)
    conflicting = (classes > 0).all(axis=1)
    return DuplicateSummary(
        feature_duplicate_rows=feature_duplicates,
        exact_duplicate_rows=exact_duplicates,
        conflicting_label_groups=int(np.count_nonzero(conflicting)),
        conflicting_label_rows=int(group_sizes[conflicting].sum()),
    )


def audit(
    dataset: TabularDataset,
    *,
    scope: str,
    impossible: Mapping[str, ImpossibleRule],
    timestamp_note: str,
    digests: NDArray[np.bytes_] | None = None,
) -> QualityReport:
    """Audit ``dataset``: missing/infinite values, constants, duplicates, classes, rules."""
    columns = [
        _column_quality(name, dataset.numeric[:, index])
        for index, name in enumerate(dataset.feature_names)
    ]
    for index, name in enumerate(dataset.categorical_names):
        values = dataset.categorical[:, index]
        distinct = len(np.unique(values))
        columns.append(
            ColumnQuality(
                name=name,
                kind="categorical",
                missing=int(np.count_nonzero(values == "")),
                positive_infinite=0,
                negative_infinite=0,
                negative=0,
                minimum=None,
                maximum=None,
                constant=distinct <= 1,
                distinct=distinct,
            )
        )
    binary = binary_counts(dataset.binary)
    minority = min(binary.values())
    return QualityReport(
        dataset_id=dataset.dataset_id,
        scope=scope,
        rows=len(dataset),
        columns=tuple(columns),
        rows_with_missing=int(np.count_nonzero(np.isnan(dataset.numeric).any(axis=1))),
        rows_with_infinite=int(np.count_nonzero(np.isinf(dataset.numeric).any(axis=1))),
        duplicates=duplicates(dataset, digests),
        binary_counts=binary,
        family_counts=counts(dataset.family.tolist()),
        label_counts=counts(dataset.labels.tolist()),
        imbalance_ratio=max(binary.values()) / minority if minority else None,
        impossible_values={
            name: int(np.count_nonzero(rule(dataset))) for name, rule in impossible.items()
        },
        timestamp_note=timestamp_note,
    )


def columns_matching(dataset: TabularDataset, names: Sequence[str]) -> NDArray[np.float64]:
    """The numeric columns ``names`` of ``dataset``, in that order."""
    return dataset.numeric[:, [dataset.feature_names.index(name) for name in names]]


def any_negative(names: Sequence[str]) -> ImpossibleRule:
    """Rows where one of ``names`` is negative."""

    def rule(dataset: TabularDataset) -> NDArray[np.bool_]:
        return bool_rows(columns_matching(dataset, names) < 0)

    return rule


def outside_unit_interval(names: Sequence[str]) -> ImpossibleRule:
    """Rows where one of ``names`` is outside [0, 1]."""

    def rule(dataset: TabularDataset) -> NDArray[np.bool_]:
        values = columns_matching(dataset, names)
        return bool_rows((values < 0) | (values > 1))

    return rule


def not_binary(names: Sequence[str]) -> ImpossibleRule:
    """Rows where one of ``names`` is neither 0 nor 1."""

    def rule(dataset: TabularDataset) -> NDArray[np.bool_]:
        values = columns_matching(dataset, names)
        return bool_rows((values != 0) & (values != 1))

    return rule


def bool_rows(matrix: NDArray[np.bool_]) -> NDArray[np.bool_]:
    """Rows where any cell is true."""
    return np.asarray(matrix.any(axis=1), dtype=np.bool_)
