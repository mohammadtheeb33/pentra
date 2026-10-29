"""CSE-CIC-IDS2018 "Processed Traffic Data for ML Algorithms": the remediation's external test.

Pre-registered in docs/PHASE_7_REMEDIATION_PLAN.md §1.5: nine files of the dataset authors'
public bucket (every day except ``Thuesday-20-02-2018``, 4 GB), under
``$ADIS_PUBLIC_DATASETS_DIR/cse-cic-ids2018``. No model ever sees these rows before the
frozen candidate reads them once.

The files carry the CICIDS-2017 flow features under shorter names, in the same order, plus
``Protocol`` and ``Timestamp`` (which CICIDS-2017's MachineLearningCVE lacks and the
dataset-native models never use). :data:`FEATURE_MAP` pairs every 2018 column with its
2017 name, so the CICIDS-2017-trained candidate reads them as its own features.

Parsing keeps every row as found except two things the files are known to contain: the
header line repeated inside a file (dropped and counted) and non-finite values (``NaN``,
``Infinity``; the row is dropped and counted, the CICIDS-2017 cleaning rule). Labels: any
label other than ``Benign`` is malicious; the family is the label text.
"""

import io
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

import numpy as np

from ml.datasets.benchmarks import cicids2017
from ml.datasets.benchmarks.common import DatasetError, TabularDataset

SUBDIRECTORY: Final = "cse-cic-ids2018"
FILES: Final = tuple(
    f"{day}_TrafficForML_CICFlowMeter.csv"
    for day in (
        "Wednesday-14-02-2018",
        "Thursday-15-02-2018",
        "Friday-16-02-2018",
        "Wednesday-21-02-2018",
        "Thursday-22-02-2018",
        "Friday-23-02-2018",
        "Wednesday-28-02-2018",
        "Thursday-01-03-2018",
        "Friday-02-03-2018",
    )
)
HEADER: Final = (
    "Dst Port", "Protocol", "Timestamp", "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts",
    "TotLen Fwd Pkts", "TotLen Bwd Pkts", "Fwd Pkt Len Max", "Fwd Pkt Len Min",
    "Fwd Pkt Len Mean", "Fwd Pkt Len Std", "Bwd Pkt Len Max", "Bwd Pkt Len Min",
    "Bwd Pkt Len Mean", "Bwd Pkt Len Std", "Flow Byts/s", "Flow Pkts/s", "Flow IAT Mean",
    "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Tot", "Fwd IAT Mean",
    "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min", "Bwd IAT Tot", "Bwd IAT Mean", "Bwd IAT Std",
    "Bwd IAT Max", "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags",
    "Bwd URG Flags", "Fwd Header Len", "Bwd Header Len", "Fwd Pkts/s", "Bwd Pkts/s",
    "Pkt Len Min", "Pkt Len Max", "Pkt Len Mean", "Pkt Len Std", "Pkt Len Var",
    "FIN Flag Cnt", "SYN Flag Cnt", "RST Flag Cnt", "PSH Flag Cnt", "ACK Flag Cnt",
    "URG Flag Cnt", "CWE Flag Count", "ECE Flag Cnt", "Down/Up Ratio", "Pkt Size Avg",
    "Fwd Seg Size Avg", "Bwd Seg Size Avg", "Fwd Byts/b Avg", "Fwd Pkts/b Avg",
    "Fwd Blk Rate Avg", "Bwd Byts/b Avg", "Bwd Pkts/b Avg", "Bwd Blk Rate Avg",
    "Subflow Fwd Pkts", "Subflow Fwd Byts", "Subflow Bwd Pkts", "Subflow Bwd Byts",
    "Init Fwd Win Byts", "Init Bwd Win Byts", "Fwd Act Data Pkts", "Fwd Seg Size Min",
    "Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean", "Idle Std",
    "Idle Max", "Idle Min", "Label",
)  # fmt: skip
"""The header of every file (read before the freeze; nothing else was)."""
NOT_FEATURES: Final = ("Protocol", "Timestamp", "Label")
FEATURE_COLUMNS: Final = tuple(name for name in HEADER if name not in NOT_FEATURES)
FEATURE_MAP: Final = dict(zip(FEATURE_COLUMNS, cicids2017.FEATURES, strict=True))
"""2018 column name → CICIDS-2017 feature name (same CICFlowMeter feature, renamed)."""
BENIGN_LABEL: Final = "Benign"


@dataclass(frozen=True, slots=True)
class Parsed:
    """One file's rows in CICIDS-2017 feature order, and what parsing dropped."""

    dataset: TabularDataset
    repeated_headers: int
    excluded_nonfinite: int
    excluded_by_label: dict[str, int] = field(default_factory=dict)


def parse_file(path: Path, *, source_index: int, keep_nonfinite: bool = False) -> Parsed:
    """Parse one file (see the module docstring).

    ``keep_nonfinite`` retains every flow for challengers with fitted imputation.
    The default preserves historical benchmark freezes and exclusion accounting.

    Raises:
        DatasetError: The header differs, a row is malformed or not numeric.
    """
    header_line = ",".join(HEADER)
    kept: list[str] = []
    labels: list[str] = []
    repeated = 0
    with path.open(encoding="utf-8") as handle:
        if handle.readline().rstrip("\r\n") != header_line:
            raise DatasetError(f"{path.name} does not have the expected header")
        for number, line in enumerate(handle, start=1):
            text = line.rstrip("\r\n")
            if text == header_line:
                repeated += 1
                continue
            if text.count(",") != len(HEADER) - 1:
                raise DatasetError(f"{path.name} row {number} is malformed")
            kept.append(text)
            labels.append(text.rsplit(",", 1)[1].strip())
    columns = [HEADER.index(name) for name in FEATURE_COLUMNS]
    try:
        numeric = np.loadtxt(
            io.StringIO("\n".join(kept)),
            delimiter=",",
            usecols=columns,
            dtype=np.float64,
            ndmin=2,
        )
    except ValueError:
        raise DatasetError(f"{path.name} has a non-numeric feature") from None
    if numeric.shape != (len(labels), len(columns)):
        raise DatasetError(f"{path.name} rows disagree between features and labels")
    finite = np.isfinite(numeric).all(axis=1)
    label_array = np.asarray(labels, dtype=np.str_)
    if keep_nonfinite:
        finite = np.ones(len(numeric), dtype=np.bool_)
    dropped = Counter(label_array[~finite].tolist())
    numeric, label_array = numeric[finite], label_array[finite]
    rows = np.arange(1, len(labels) + 1, dtype=np.int64)[finite]
    count = len(label_array)
    binary = (label_array != BENIGN_LABEL).astype(np.int8)
    return Parsed(
        dataset=TabularDataset(
            dataset_id="cse_cic_ids2018",
            sources=FILES,
            feature_names=cicids2017.FEATURES,
            numeric=np.ascontiguousarray(numeric),
            categorical_names=(),
            categorical=np.empty((count, 0), dtype=np.str_),
            labels=label_array,
            binary=binary,
            family=label_array,
            source=np.full(count, source_index, dtype=np.int16),
            row=rows,
        ),
        repeated_headers=repeated,
        excluded_nonfinite=int((~finite).sum()),
        excluded_by_label=dict(sorted(dropped.items())),
    )
