"""UNSW-NB15 (UNSW Canberra, 2015): the zero-day confirmation dataset of 2026-10-28.

The four full CSV files ``UNSW-NB15_1.csv`` .. ``_4.csv`` (2,540,044 records, no header;
columns as in ``NUSW-NB15_features.csv``) under ``$ADIS_PUBLIC_DATASETS_DIR/unsw_nb15``.
Downloaded from the authors' official OneDrive folder linked from
https://research.unsw.edu.au/projects/unsw-nb15-dataset (free academic research use;
cite Moustafa and Slay, 2015).

Parsing rules, fixed before any row was read (docs/ZERO_DAY_EVALUATION_AR.md §8):

* ports may be decimal, hexadecimal (``0x000b``) or ``-``: hexadecimal is converted,
  ``-`` and empty become -1;
* empty or blank numeric fields (``ct_flw_http_mthd``, ``is_ftp_login``, ``ct_ftp_cmd``)
  become 0;
* the category is ``benign`` when ``Label`` is 0, else the stripped, lower-cased
  ``attack_cat`` with ``backdoors`` folded into ``backdoor``; an attack without a category
  is ``unlabelled_attack`` (counted, never dropped).

Model inputs exclude identities and times (``srcip``, ``sport``, ``dstip``, ``Stime``,
``Ltime``), the random TCP base sequence numbers (``stcpb``, ``dtcpb``) and the labels.
:data:`TTL_FEATURES` are a known artefact of the testbed (attack traffic came from
dedicated hosts): the headline variant excludes them, a declared sensitivity variant keeps
them. Identities and times are returned separately, for time-window context only.
"""

import csv
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import numpy as np
from numpy.typing import NDArray

from ml.datasets.benchmarks.common import DatasetError

SUBDIRECTORY: Final = "unsw_nb15"
FILES: Final = tuple(f"UNSW-NB15_{i}.csv" for i in range(1, 5))
COLUMNS: Final = (
    "srcip", "sport", "dstip", "dsport", "proto", "state", "dur", "sbytes", "dbytes",
    "sttl", "dttl", "sloss", "dloss", "service", "Sload", "Dload", "Spkts", "Dpkts",
    "swin", "dwin", "stcpb", "dtcpb", "smeansz", "dmeansz", "trans_depth", "res_bdy_len",
    "Sjit", "Djit", "Stime", "Ltime", "Sintpkt", "Dintpkt", "tcprtt", "synack", "ackdat",
    "is_sm_ips_ports", "ct_state_ttl", "ct_flw_http_mthd", "is_ftp_login", "ct_ftp_cmd",
    "ct_srv_src", "ct_srv_dst", "ct_dst_ltm", "ct_src_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "attack_cat", "Label",
)  # fmt: skip
"""Column order of every file (``NUSW-NB15_features.csv``; ``ct_src_ ltm`` unspaced)."""
CATEGORICAL: Final = ("proto", "state", "service")
NOT_FEATURES: Final = (
    "srcip", "sport", "dstip", "Stime", "Ltime", "stcpb", "dtcpb", "attack_cat", "Label",
)  # fmt: skip
TTL_FEATURES: Final = ("sttl", "dttl", "ct_state_ttl")
NUMERIC_WITH_TTL: Final = tuple(
    c for c in COLUMNS if c not in NOT_FEATURES and c not in CATEGORICAL
)
NUMERIC: Final = tuple(c for c in NUMERIC_WITH_TTL if c not in TTL_FEATURES)
PORTS: Final = ("sport", "dsport")


@dataclass(frozen=True, slots=True)
class Parsed:
    """One file: model inputs, categories and the time-window context, row-aligned."""

    numeric: NDArray[np.float64]
    """Columns of :data:`NUMERIC_WITH_TTL`."""
    categorical: NDArray[np.str_]
    category: NDArray[np.str_]
    start: NDArray[np.int64]
    """``Stime``, epoch seconds."""
    source_ip: NDArray[np.str_]
    destination_ip: NDArray[np.str_]
    unlabelled_attacks: int


def _port(text: str) -> float:
    value = text.strip()
    if value in ("", "-"):
        return -1.0
    try:
        return float(int(value, 0))
    except ValueError:
        raise DatasetError("a port is not an integer") from None


def _number(text: str) -> float:
    value = text.strip()
    if not value:
        return 0.0
    try:
        return float(value)
    except ValueError:
        raise DatasetError("a numeric field is not a number") from None


def _category(label: str, attack: str) -> str:
    if label.strip() == "0":
        return "benign"
    if label.strip() != "1":
        raise DatasetError("Label is neither 0 nor 1")
    name = attack.strip().lower()
    if not name:
        return "unlabelled_attack"
    return "backdoor" if name == "backdoors" else name


def parse_file(path: Path) -> Parsed:
    """Parse one file (see the module docstring).

    Raises:
        DatasetError: A row does not have 49 fields or a value is malformed.
    """
    index = {name: i for i, name in enumerate(COLUMNS)}
    numeric_columns = [index[c] for c in NUMERIC_WITH_TTL]
    categorical_columns = [index[c] for c in CATEGORICAL]
    numeric: list[list[float]] = []
    categorical: list[list[str]] = []
    category: list[str] = []
    start: list[int] = []
    sources: list[str] = []
    destinations: list[str] = []
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        for number, row in enumerate(csv.reader(handle), start=1):
            if len(row) != len(COLUMNS):
                raise DatasetError(f"{path.name} row {number} does not have 49 fields")
            numeric.append(
                [_port(row[i]) if COLUMNS[i] in PORTS else _number(row[i]) for i in numeric_columns]
            )
            categorical.append([row[i].strip() for i in categorical_columns])
            category.append(_category(row[index["Label"]], row[index["attack_cat"]]))
            start.append(int(_number(row[index["Stime"]])))
            sources.append(row[index["srcip"]].strip())
            destinations.append(row[index["dstip"]].strip())
    categories = np.asarray(category, dtype=np.str_)
    return Parsed(
        numeric=np.asarray(numeric, dtype=np.float64).reshape(-1, len(NUMERIC_WITH_TTL)),
        categorical=np.asarray(categorical, dtype=np.str_).reshape(-1, len(CATEGORICAL)),
        category=categories,
        start=np.asarray(start, dtype=np.int64),
        source_ip=np.asarray(sources, dtype=np.str_),
        destination_ip=np.asarray(destinations, dtype=np.str_),
        unlabelled_attacks=int(np.sum(categories == "unlabelled_attack")),
    )
