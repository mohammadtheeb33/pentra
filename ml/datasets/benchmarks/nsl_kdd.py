"""NSL-KDD parser: KDDTrain+ / KDDTest+ rows into a ``TabularDataset``, nothing fitted.

The files have no header: 41 connection features, the attack label and a difficulty
score. The difficulty counts how many of 21 learners classified the record correctly; it
is derived from labels and models, so it is kept as metadata and is never a feature.
Protocol, service and flag stay strings: encoding them needs a vocabulary, which is fitted
by training on its fit partition only.
"""

import csv
import math
from pathlib import Path
from typing import Final

import numpy as np

from ml.datasets.benchmarks.common import DatasetError, TabularDataset
from ml.datasets.benchmarks.labels import normalize

PARSER_VERSION: Final = "nsl-kdd-parser-v1"
TRAIN_FILE: Final = "nsl_kdd_train.csv"
TEST_FILE: Final = "nsl_kdd_test.csv"
SOURCES: Final = (TRAIN_FILE, TEST_FILE)

COLUMNS: Final = (
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
)
CATEGORICAL: Final = ("protocol_type", "service", "flag")
NUMERIC: Final = tuple(name for name in COLUMNS if name not in CATEGORICAL)
LABEL_COLUMN: Final = "label"
DIFFICULTY_COLUMN: Final = "difficulty"
_WIDTH: Final = len(COLUMNS) + 2
_CATEGORICAL_INDEX: Final = tuple(COLUMNS.index(name) for name in CATEGORICAL)
_NUMERIC_INDEX: Final = tuple(COLUMNS.index(name) for name in NUMERIC)


def parse(path: Path, *, source_index: int) -> TabularDataset:
    """Parse one NSL-KDD file; every row must have exactly 43 well-formed fields.

    Raises:
        DatasetError: A row has the wrong width, a non-numeric or non-finite feature, or
            an unknown label (messages give the row number, never the value).
    """
    numeric: list[list[float]] = []
    categorical: list[tuple[str, ...]] = []
    labels: list[str] = []
    difficulty: list[float] = []
    with path.open(encoding="ascii", newline="") as handle:
        for number, fields in enumerate(csv.reader(handle), start=1):
            if len(fields) != _WIDTH:
                raise DatasetError(f"row {number} has {len(fields)} fields, expected {_WIDTH}")
            try:
                values = [float(fields[index]) for index in _NUMERIC_INDEX]
                level = float(fields[-1])
            except ValueError:
                raise DatasetError(f"row {number} has a non-numeric feature") from None
            if not all(math.isfinite(value) for value in (*values, level)):
                raise DatasetError(f"row {number} has a non-finite feature")
            numeric.append(values)
            categorical.append(tuple(fields[index] for index in _CATEGORICAL_INDEX))
            labels.append(fields[-2])
            difficulty.append(level)
    if not labels:
        raise DatasetError("empty file")
    normalized = [normalize("nsl_kdd", label) for label in labels]
    return TabularDataset(
        dataset_id="nsl_kdd",
        sources=SOURCES,
        feature_names=NUMERIC,
        numeric=np.asarray(numeric, dtype=np.float64),
        categorical_names=CATEGORICAL,
        categorical=np.asarray(categorical, dtype=np.str_).reshape(len(labels), len(CATEGORICAL)),
        labels=np.asarray(labels, dtype=np.str_),
        binary=np.asarray([value for value, _ in normalized], dtype=np.int8),
        family=np.asarray([family for _, family in normalized], dtype=np.str_),
        source=np.full(len(labels), source_index, dtype=np.int16),
        row=np.arange(1, len(labels) + 1, dtype=np.int64),
        metadata={DIFFICULTY_COLUMN: np.asarray(difficulty, dtype=np.float64)},
    )


def load(root: Path) -> tuple[TabularDataset, TabularDataset]:
    """KDDTrain+ and KDDTest+ under ``root``."""
    return (
        parse(root / TRAIN_FILE, source_index=0),
        parse(root / TEST_FILE, source_index=1),
    )
