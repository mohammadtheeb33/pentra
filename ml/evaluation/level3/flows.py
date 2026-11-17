"""Flow records of the level-3 datasets as one compact table (annex G-a).

Every reader yields the same columns, row-aligned NumPy arrays:

* ``start`` and ``end`` (epoch seconds): a NetFlow-style record is exported when the flow
  ends, so ``end`` is when ADIS would receive it;
* ``protocol``, ``src``, ``sport``, ``dst``, ``dport`` (strings are interned: one object
  per distinct value), ``sent`` (bytes from the source) and ``received`` (bytes back);
* ``label``: 1 malicious, 0 confirmed benign, -1 unknown; ``family`` the attack family.

Formats follow each dataset's documentation; a row that cannot be read is counted, never
guessed. CTU-13 (bidirectional NetFlow, Garcia et al. 2014): ``From-Botnet`` flows are
malicious, ``Normal`` flows confirmed benign, ``Background`` and ``To-Botnet`` unknown.
TON_IoT network (Moustafa 2021): ``label`` 1 is malicious with ``type`` its family, 0 benign.
"""

import csv
from array import array
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import numpy as np
from numpy.typing import NDArray

PROTOCOLS: Final = {
    "tcp": "tcp",
    "udp": "udp",
    "sctp": "sctp",
    "icmp": "icmp",
    "ipv6-icmp": "icmpv6",
    "icmpv6": "icmpv6",
    "igmp": "igmp",
    "gre": "gre",
    "esp": "esp",
    "ah": "ah",
}
"""Dataset protocol names to canonical ones; any other becomes ``other``."""


@dataclass(slots=True)
class FlowTable:
    """Row-aligned flow columns, plus how many rows could not be read."""

    start: NDArray[np.float64]
    end: NDArray[np.float64]
    protocol: NDArray[Any]
    src: NDArray[Any]
    sport: NDArray[np.int32]
    dst: NDArray[Any]
    dport: NDArray[np.int32]
    sent: NDArray[np.int64]
    received: NDArray[np.int64]
    label: NDArray[np.int8]
    family: NDArray[Any]
    unreadable: int = 0

    def __len__(self) -> int:
        return len(self.start)


_NUMERIC: Final = {
    "start": ("d", np.float64),
    "end": ("d", np.float64),
    "sport": ("l", np.int32),
    "dport": ("l", np.int32),
    "sent": ("q", np.int64),
    "received": ("q", np.int64),
    "label": ("b", np.int8),
}
_TEXT: Final = ("protocol", "src", "dst", "family")


@dataclass(slots=True)
class _Builder:
    """Columns grown row by row: typed arrays for numbers, interned strings for text."""

    numbers: dict[str, array[Any]] = field(
        default_factory=lambda: {name: array(code) for name, (code, _) in _NUMERIC.items()}
    )
    texts: dict[str, list[str]] = field(default_factory=lambda: {name: [] for name in _TEXT})
    strings: dict[str, str] = field(default_factory=dict)
    unreadable: int = 0

    def add(self, **row: Any) -> None:  # noqa: ANN401 - column values
        for name, value in row.items():
            if name in self.texts:
                self.texts[name].append(self.strings.setdefault(value, value))
            else:
                self.numbers[name].append(value)

    def table(self) -> FlowTable:
        numbers = {
            name: np.asarray(memoryview(self.numbers.pop(name))).astype(_NUMERIC[name][1])
            for name in list(self.numbers)
        }
        texts = {name: np.asarray(self.texts.pop(name), dtype=object) for name in list(self.texts)}
        return FlowTable(**numbers, **texts, unreadable=self.unreadable)


def protocol_of(name: str) -> str:
    """The canonical protocol of a dataset protocol name."""
    return PROTOCOLS.get(name.strip().lower(), "other")


def port_of(text: str, protocol: str) -> int:
    """A port, decimal or hexadecimal; 0 when absent or for portless protocols."""
    value = text.strip()
    if protocol not in ("tcp", "udp", "sctp") or value in ("", "-"):
        return 0
    number = int(value, 16) if value.lower().startswith("0x") else int(float(value))
    if not 0 <= number <= 65_535:
        raise ValueError("port out of range")
    return number


def ctu13_label(label: str) -> tuple[int, str]:
    """CTU-13's label text to (label, family)."""
    if "From-Botnet" in label:
        return 1, "botnet"
    if "Normal" in label:
        return 0, "normal"
    return -1, "unknown"


def read_ctu13(path: Path) -> FlowTable:
    """One CTU-13 scenario's ``.binetflow`` file."""
    builder = _Builder()
    with path.open(newline="", encoding="utf-8-sig", errors="replace") as stream:
        rows = csv.reader(stream)
        header = next(rows)
        index = {name.strip(): position for position, name in enumerate(header)}
        for row in rows:
            try:
                start = (
                    datetime.strptime(row[index["StartTime"]], "%Y/%m/%d %H:%M:%S.%f")
                    .replace(tzinfo=UTC)
                    .timestamp()
                )
                duration = max(0.0, float(row[index["Dur"]] or 0))
                protocol = protocol_of(row[index["Proto"]])
                total = int(float(row[index["TotBytes"]]))
                sent = int(float(row[index["SrcBytes"]]))
                label, family = ctu13_label(row[index["Label"]])
                builder.add(
                    start=start,
                    end=start + duration,
                    protocol=protocol,
                    src=row[index["SrcAddr"]].strip(),
                    sport=port_of(row[index["Sport"]], protocol),
                    dst=row[index["DstAddr"]].strip(),
                    dport=port_of(row[index["Dport"]], protocol),
                    sent=max(0, sent),
                    received=max(0, total - sent),
                    label=label,
                    family=family,
                )
            except (ValueError, IndexError, KeyError):
                builder.unreadable += 1
    return builder.table()


def read_ton_iot(paths: Iterable[Path]) -> FlowTable:
    """The TON_IoT processed network files, as one network."""
    builder = _Builder()
    for path in paths:
        with path.open(newline="", encoding="utf-8-sig", errors="replace") as stream:
            rows = csv.reader(stream)
            header = next(rows)
            index = {name.strip(): position for position, name in enumerate(header)}
            for row in rows:
                try:
                    start = float(row[index["ts"]])
                    duration = max(0.0, float(row[index["duration"]] or 0))
                    protocol = protocol_of(row[index["proto"]])
                    malicious = row[index["label"]].strip() == "1"
                    builder.add(
                        start=start,
                        end=start + duration,
                        protocol=protocol,
                        src=row[index["src_ip"]].strip(),
                        sport=port_of(row[index["src_port"]], protocol),
                        dst=row[index["dst_ip"]].strip(),
                        dport=port_of(row[index["dst_port"]], protocol),
                        sent=max(0, int(float(row[index["src_bytes"]] or 0))),
                        received=max(0, int(float(row[index["dst_bytes"]] or 0))),
                        label=1 if malicious else 0,
                        family=row[index["type"]].strip() if malicious else "normal",
                    )
                except (ValueError, IndexError, KeyError):
                    builder.unreadable += 1
    return builder.table()


def read_cidds(path: Path, *, limit: int | None = None) -> FlowTable:
    """A CIDDS-001 traffic file (visible: only for testing this path)."""
    from ml.datasets.benchmarks import cidds_001

    parsed = cidds_001.parse_file(path)
    size = len(parsed.start) if limit is None else min(limit, len(parsed.start))
    builder = _Builder()
    numeric = parsed.numeric
    for row in range(size):
        protocol = protocol_of(str(parsed.protocol[row]))
        builder.add(
            start=float(parsed.start[row]),
            end=float(parsed.start[row]) + max(0.0, float(numeric[row, 0])),
            protocol=protocol,
            src=_address(str(parsed.source_ip[row])),
            sport=0,
            dst=_address(str(parsed.destination_ip[row])),
            dport=int(parsed.destination_port[row]) if protocol in ("tcp", "udp") else 0,
            sent=max(0, int(numeric[row, 3])),
            received=0,
            label=int(parsed.binary[row]),
            family=str(parsed.category[row]),
        )
    return builder.table()


def _address(text: str) -> str:
    """CIDDS placeholders (``EXT_SERVER``) to stable private addresses; addresses unchanged."""
    parts = text.split(".")
    if len(parts) == 4 and all(part.isdigit() for part in parts):
        return text
    code = sum(ord(char) * (index + 1) for index, char in enumerate(text)) % 65_000
    return f"10.250.{code // 256}.{code % 256 or 1}"


def rows(table: FlowTable) -> Iterator[int]:
    """Row indices in receipt order (flow end, then start)."""
    yield from np.lexsort((table.start, table.end)).tolist()
