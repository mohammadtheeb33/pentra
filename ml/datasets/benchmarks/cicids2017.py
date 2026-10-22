"""CICIDS-2017 (MachineLearningCVE CSV edition) parser and cleaning policy.

This edition has 78 flow features and a label per row, one file per capture session. It
has **no timestamp, no address and no flow id**: the only time information is the day of
the file (Monday 3 to Friday 7 July 2017 in the dataset description), and nothing allows
grouping rows into sessions.

Parsing keeps every column and row as found. Cleaning is a separate, documented policy:

- ``Fwd Header Length`` appears twice; the second copy is dropped after checking it is
  identical to the first (cleaning refuses otherwise);
- rows with a non-finite feature (``Flow Bytes/s`` and ``Flow Packets/s`` contain
  ``NaN`` and ``Infinity`` for zero-duration flows) are excluded and counted.

Negative values (for example the ``-1`` "not observed" sentinel of ``Init_Win_bytes_*``)
are kept and reported by the quality audit.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Final

import numpy as np
from numpy.typing import NDArray

from ml.datasets.benchmarks.common import DatasetError, TabularDataset, concatenate, counts
from ml.datasets.benchmarks.labels import normalize

PARSER_VERSION: Final = "cicids2017-mlcve-parser-v1"
CLEANING_VERSION: Final = "cicids2017-cleaning-v1"
SUBDIRECTORY: Final = "cicids2017"
"""The files live in this directory under the public dataset root."""

FILES: Final[tuple[tuple[str, str], ...]] = (
    ("monday", "Monday-WorkingHours.pcap_ISCX.csv"),
    ("tuesday", "Tuesday-WorkingHours.pcap_ISCX.csv"),
    ("wednesday", "Wednesday-workingHours.pcap_ISCX.csv"),
    ("thursday", "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv"),
    ("thursday", "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv"),
    ("friday", "Friday-WorkingHours-Morning.pcap_ISCX.csv"),
    ("friday", "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv"),
    ("friday", "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"),
)
"""Every file in capture order, with its day."""
SOURCES: Final = tuple(name for _, name in FILES)
DAY_OF_SOURCE: Final = tuple(day for day, _ in FILES)

HEADER: Final = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
    "Label",
)
"""The header of every file, names stripped of the leading spaces the files contain."""
DUPLICATE_COLUMN: Final = 55
"""The second ``Fwd Header Length``, dropped by cleaning."""
RAW_FEATURES: Final = tuple(
    f"{name}.1" if index == DUPLICATE_COLUMN else name for index, name in enumerate(HEADER[:-1])
)
FEATURES: Final = tuple(name for i, name in enumerate(RAW_FEATURES) if i != DUPLICATE_COLUMN)


def parse_file(path: Path, *, source_index: int) -> TabularDataset:
    """Parse one file exactly as found (all 78 numeric columns, every row).

    Raises:
        DatasetError: The header differs, a row is malformed or a label is unknown.
    """
    with path.open("rb") as handle:
        header = handle.readline().decode("utf-8").rstrip("\r\n")
        if tuple(name.strip() for name in header.split(",")) != HEADER:
            raise DatasetError(f"{path.name} does not have the expected header")
        raw_labels: list[bytes] = []
        for number, line in enumerate(handle, start=1):
            parts = line.rstrip(b"\r\n").rsplit(b",", 1)
            if len(parts) != 2 or line.count(b",") != len(HEADER) - 1:
                raise DatasetError(f"{path.name} row {number} is malformed")
            raw_labels.append(parts[1].strip())
    try:
        labels = [value.decode("utf-8") for value in raw_labels]
    except UnicodeDecodeError:
        raise DatasetError(f"{path.name} has a label that is not UTF-8") from None
    try:
        numeric = np.loadtxt(
            path,
            delimiter=",",
            skiprows=1,
            usecols=range(len(RAW_FEATURES)),
            dtype=np.float64,
            encoding="utf-8",
            ndmin=2,
        )
    except ValueError:
        raise DatasetError(f"{path.name} has a non-numeric feature") from None
    if numeric.shape != (len(labels), len(RAW_FEATURES)):
        raise DatasetError(f"{path.name} rows disagree between features and labels")
    normalized = [normalize("cicids2017", label) for label in labels]
    count = len(labels)
    return TabularDataset(
        dataset_id="cicids2017",
        sources=SOURCES,
        feature_names=RAW_FEATURES,
        numeric=numeric,
        categorical_names=(),
        categorical=np.empty((count, 0), dtype=np.str_),
        labels=np.asarray(labels, dtype=np.str_),
        binary=np.asarray([value for value, _ in normalized], dtype=np.int8),
        family=np.asarray([family for _, family in normalized], dtype=np.str_),
        source=np.full(count, source_index, dtype=np.int16),
        row=np.arange(1, count + 1, dtype=np.int64),
    )


def load(root: Path, days: tuple[str, ...] | None = None) -> TabularDataset:
    """Every file of ``days`` (all days by default) under ``root/cicids2017``, in order."""
    parts = [
        parse_file(root / SUBDIRECTORY / name, source_index=index)
        for index, (day, name) in enumerate(FILES)
        if days is None or day in days
    ]
    return concatenate(parts)


@dataclass(frozen=True, slots=True)
class CleanResult:
    """The cleaned rows and what cleaning excluded."""

    dataset: TabularDataset
    excluded_nonfinite: int
    excluded_by_label: dict[str, int]
    excluded_by_source: dict[str, int]


def nonfinite_rows(dataset: TabularDataset) -> NDArray[np.bool_]:
    """Rows with a NaN or infinite feature."""
    return ~np.isfinite(dataset.numeric).all(axis=1)


def clean(dataset: TabularDataset) -> CleanResult:
    """Apply the cleaning policy of the module docstring (row-wise; nothing is fitted).

    Raises:
        DatasetError: The two ``Fwd Header Length`` columns differ.
    """
    if dataset.feature_names != RAW_FEATURES:
        raise DatasetError("cleaning expects freshly parsed CICIDS-2017 rows")
    first = dataset.numeric[:, HEADER.index("Fwd Header Length")]
    second = dataset.numeric[:, DUPLICATE_COLUMN]
    if not np.array_equal(first, second, equal_nan=True):
        raise DatasetError("the duplicated Fwd Header Length columns differ")
    keep_columns = [index for index in range(len(RAW_FEATURES)) if index != DUPLICATE_COLUMN]
    excluded = nonfinite_rows(dataset)
    dropped = dataset.take(excluded)
    kept = dataset.take(~excluded)
    cleaned = TabularDataset(
        dataset_id=kept.dataset_id,
        sources=kept.sources,
        feature_names=FEATURES,
        numeric=np.ascontiguousarray(kept.numeric[:, keep_columns]),
        categorical_names=(),
        categorical=kept.categorical,
        labels=kept.labels,
        binary=kept.binary,
        family=kept.family,
        source=kept.source,
        row=kept.row,
    )
    return CleanResult(
        dataset=cleaned,
        excluded_nonfinite=len(dropped),
        excluded_by_label=counts(dropped.labels.tolist()),
        excluded_by_source=counts(SOURCES[int(index)] for index in dropped.source),
    )
