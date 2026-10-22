"""Small files in the exact formats of NSL-KDD and CICIDS-2017 (no real data)."""

from collections.abc import Sequence
from pathlib import Path

from ml.datasets.benchmarks import cicids2017, nsl_kdd


def kdd_row(
    label: str = "normal",
    *,
    protocol: str = "tcp",
    service: str = "http",
    flag: str = "SF",
    src_bytes: float = 200,
    rate: float = 0.0,
    difficulty: int = 21,
) -> str:
    """One NSL-KDD line: 41 features, the label and the difficulty."""
    values: list[str] = []
    for name in nsl_kdd.COLUMNS:
        if name == "protocol_type":
            values.append(protocol)
        elif name == "service":
            values.append(service)
        elif name == "flag":
            values.append(flag)
        elif name == "src_bytes":
            values.append(str(src_bytes))
        elif name.endswith("_rate"):
            values.append(f"{rate:.2f}")
        else:
            values.append("0")
    return ",".join([*values, label, str(difficulty)])


def write_kdd(path: Path, rows: Sequence[str]) -> Path:
    """Write NSL-KDD lines (no header, as in the real files)."""
    path.write_text("\n".join(rows) + "\n", encoding="ascii")
    return path


# The real files put a space before most names; the parser strips them.
_HEADER_LINE = ",".join(
    f" {name}" if index else name for index, name in enumerate(cicids2017.HEADER)
)


def cic_row(
    label: str = "BENIGN", *, port: float = 443, duration: float = 10, rate: str = "5"
) -> str:
    """One CICIDS-2017 line: 78 numeric features (the duplicate column equals its twin)."""
    values = ["0"] * 78
    values[0] = str(port)
    values[1] = str(duration)
    values[14] = rate  # Flow Bytes/s
    values[15] = rate  # Flow Packets/s
    values[34] = "40"
    values[cicids2017.DUPLICATE_COLUMN] = "40"
    values[66] = "-1"  # Init_Win_bytes_forward sentinel
    return ",".join([*values, label])


def write_cic(path: Path, rows: Sequence[str]) -> Path:
    """Write a CICIDS-2017 file with its header."""
    path.write_text("\n".join([_HEADER_LINE, *rows]) + "\n", encoding="utf-8")
    return path
