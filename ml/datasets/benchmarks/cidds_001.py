"""CIDDS-001 (Coburg, 2017): the independent zero-day confirmation dataset of 2026-10-28.

The OpenStack internal NetFlow weeks ``CIDDS-001-internal-week1.csv`` and ``week2.csv``
(the two weeks that contain attacks; weeks 3-4 are benign only) under
``$ADIS_PUBLIC_DATASETS_DIR/cidds_001/CIDDS-001/traffic/OpenStack``. Downloaded from the
authors' official archive linked from https://www.hs-coburg.de/cidds/ (free for research;
cite Ring et al., 2017). A different network from every other dataset used here, with
timestamps and addresses, so the time-window detectors can be confirmed on unseen traffic.

Parsing rules, fixed before any row was read (docs/ZERO_DAY_EVALUATION_AR.md §10):

* ``Bytes`` may carry an ``M`` suffix (``2.1 M`` = 2,100,000); nothing else is scaled.
* ``Flags`` is a six-character string (URG, ACK, PSH, RST, SYN, FIN); each becomes a 0/1
  feature, and a field that is not six characters (non-TCP) becomes all zeros.
* the category is ``benign`` when ``class`` is ``normal``; an ``attacker`` or ``victim``
  flow takes its lower-cased ``attackType`` (``dos``, ``portscan``, ``pingscan``,
  ``bruteforce``). The internal weeks carry no ``suspicious`` or ``unknown`` flows.
* model inputs exclude the identities and time (``Date first seen``, ``Src IP Addr``,
  ``Src Pt``, ``Dst IP Addr``) and the label columns; the source port is an ephemeral
  identity. Identities and times are returned separately, for time-window context only.
"""

import csv
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final

import numpy as np
from numpy.typing import NDArray

from ml.datasets.benchmarks.common import DatasetError

SUBDIRECTORY: Final = "cidds_001/CIDDS-001/traffic/OpenStack"
FILES: Final = ("CIDDS-001-internal-week1.csv", "CIDDS-001-internal-week2.csv")
COLUMNS: Final = (
    "Date first seen", "Duration", "Proto", "Src IP Addr", "Src Pt", "Dst IP Addr",
    "Dst Pt", "Packets", "Bytes", "Flows", "Flags", "Tos",
    "class", "attackType", "attackID", "attackDescription",
)  # fmt: skip
FLAG_NAMES: Final = ("flag_urg", "flag_ack", "flag_psh", "flag_rst", "flag_syn", "flag_fin")
NUMERIC: Final = ("duration", "dst_port", "packets", "bytes", "tos", *FLAG_NAMES)
CATEGORICAL: Final = ("proto",)
_CHUNK: Final = 500_000


@dataclass(frozen=True, slots=True)
class Parsed:
    """One file: model inputs, categories and the time-window context, row-aligned."""

    numeric: NDArray[np.float64]
    """Columns of :data:`NUMERIC`."""
    categorical: NDArray[np.str_]
    binary: NDArray[np.int8]
    category: NDArray[np.str_]
    start: NDArray[np.int64]
    """``Date first seen``, epoch seconds."""
    source_ip: NDArray[np.str_]
    destination_ip: NDArray[np.str_]
    destination_port: NDArray[np.int64]
    protocol: NDArray[np.str_]


def parse_bytes(text: str) -> float:
    """``108`` or ``2.1 M`` (mega) to a float count of bytes."""
    value = text.strip()
    try:
        if value.endswith("M"):
            return float(value[:-1]) * 1_000_000
        return float(value)
    except ValueError:
        raise DatasetError("a byte count is not a number") from None


def parse_flags(text: str) -> tuple[int, int, int, int, int, int]:
    """The six TCP flag bits; a field that is not six characters becomes all zeros."""
    value = text.strip()
    if len(value) != 6:
        return (0, 0, 0, 0, 0, 0)
    return tuple(0 if character == "." else 1 for character in value)  # type: ignore[return-value]


def _category(cls: str, attack: str) -> str:
    name = cls.strip()
    if name == "normal":
        return "benign"
    if name in ("attacker", "victim"):
        return attack.strip().lower()
    raise DatasetError(f"unexpected class {name!r}")


def _port(text: str) -> int:
    try:
        return int(float(text.strip()))
    except ValueError:
        raise DatasetError("a port is not a number") from None


def _epochs(stamps: list[str]) -> NDArray[np.int64]:
    """Vectorized ``YYYY-MM-DD HH:MM:SS.fff`` to epoch seconds (UTC, truncated)."""
    iso = np.char.replace(np.asarray(stamps, dtype=np.str_), " ", "T")
    return (iso.astype("datetime64[s]").astype(np.int64)).astype(np.int64)


def _chunks(rows: Iterator[list[str]], size: int) -> Iterator[list[list[str]]]:
    batch: list[list[str]] = []
    for row in rows:
        batch.append(row)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch


def parse_file(path: Path) -> Parsed:
    """Parse one CIDDS-001 flow file in bounded chunks (see the module docstring).

    Raises:
        DatasetError: The header differs or a row is malformed.
    """
    numeric_parts: list[NDArray[np.float64]] = []
    proto_parts: list[list[str]] = []
    category_parts: list[list[str]] = []
    stamp_parts: list[str] = []
    src_parts: list[list[str]] = []
    dst_parts: list[list[str]] = []
    dport_parts: list[list[int]] = []
    with path.open(encoding="utf-8", errors="replace", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader, None)
        if header != list(COLUMNS):
            raise DatasetError(f"{path.name} does not have the expected CIDDS-001 header")
        for batch in _chunks(reader, _CHUNK):
            rows = [_row(path, raw, number) for number, raw in enumerate(batch, 1)]
            numeric_parts.append(np.asarray([r[0] for r in rows], dtype=np.float64))
            proto_parts.append([r[1] for r in rows])
            category_parts.append([r[2] for r in rows])
            stamp_parts.extend(r[3] for r in rows)
            src_parts.append([r[4] for r in rows])
            dst_parts.append([r[5] for r in rows])
            dport_parts.append([r[6] for r in rows])
    numeric = (
        np.concatenate(numeric_parts)
        if numeric_parts
        else np.empty((0, len(NUMERIC)), dtype=np.float64)
    )
    dport = np.asarray([v for part in dport_parts for v in part], dtype=np.int64)
    protocol = _flatten_str(proto_parts)
    category = _flatten_str(category_parts)
    return Parsed(
        numeric=numeric.reshape(-1, len(NUMERIC)),
        categorical=protocol.reshape(-1, 1),
        binary=(category != "benign").astype(np.int8),
        category=category,
        start=_epochs(stamp_parts),
        source_ip=_flatten_str(src_parts),
        destination_ip=_flatten_str(dst_parts),
        destination_port=dport,
        protocol=protocol,
    )


def _flatten_str(parts: list[list[str]]) -> NDArray[np.str_]:
    return np.asarray([value for part in parts for value in part], dtype=np.str_)


def _row(
    path: Path, raw: Sequence[str], number: int
) -> tuple[list[float], str, str, str, str, str, int]:
    if len(raw) != len(COLUMNS):
        raise DatasetError(f"{path.name} row {number} does not have {len(COLUMNS)} fields")
    duration = float(raw[1].strip() or "0")
    dst_port = _port(raw[6])
    values = [
        duration,
        float(dst_port),
        parse_bytes(raw[7]),  # Packets
        parse_bytes(raw[8]),  # Bytes
        float(raw[11].strip() or "0"),  # Tos
        *parse_flags(raw[10]),
    ]
    return (
        values,
        raw[2].strip(),  # proto
        _category(raw[12], raw[13]),
        raw[0].strip(),  # date first seen
        raw[3].strip(),  # src ip
        raw[5].strip(),  # dst ip
        dst_port,
    )
