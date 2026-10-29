"""Time-window context for flow-level zero-day detection.

Frozen on 2026-10-28, before any UNSW-NB15 result was read (docs/ZERO_DAY_EVALUATION_AR.md
§8). A flood or a scan is rarely visible in one flow; it is visible in what the flow's
minute looks like. Every flow receives features of its one-minute window (tumbling,
``start // 60``), computed from the unlabelled stream of its source file (no label is
read). A deployment would emit them when the minute closes, so their detection delay is
at most :data:`WINDOW_SECONDS`.

* ``window_burst_signature``: ``log((c + 1) / (s * n + 1))``, where ``c`` counts the
  minute's flows with this flow's discrete signature, ``n`` all flows of the minute, and
  ``s`` the signature's smoothed share among benign FIT flows. Large when a combination
  rare in the baseline suddenly dominates a minute.
* ``window_burst_service``: the same for the (protocol, destination port) service.
* When addresses are known: ``window_source_rate`` (flows from the source in the minute),
  ``window_source_ports`` and ``window_source_hosts`` (distinct destination ports and
  addresses it reached), ``window_destination_sources`` (distinct sources that reached
  the destination).
"""

import hashlib
from dataclasses import dataclass
from typing import Any, Final

import numpy as np
from numpy.typing import NDArray

WINDOW_SECONDS: Final = 60
NAMES: Final = (
    "window_burst_signature",
    "window_burst_service",
    "window_source_rate",
    "window_source_ports",
    "window_source_hosts",
    "window_destination_sources",
)


@dataclass(frozen=True, slots=True)
class Context:
    """Per-flow stream context, row-aligned with one cached source file."""

    start: NDArray[np.int64]
    """Flow start, epoch seconds."""
    service: NDArray[np.int64]
    """Stable code of (protocol, destination port)."""
    port: NDArray[np.int64]
    source: NDArray[np.int64] | None = None
    """Stable address codes, or None when the dataset has no addresses."""
    destination: NDArray[np.int64] | None = None


def stable_codes(values: NDArray[np.str_]) -> NDArray[np.int64]:
    """A 63-bit code per string, identical across files and runs."""
    uniques, inverse = np.unique(values, return_inverse=True)
    codes = np.asarray(
        [
            int.from_bytes(hashlib.blake2b(v.encode(), digest_size=8).digest(), "little") >> 1
            for v in uniques.tolist()
        ],
        dtype=np.int64,
    )
    return codes[inverse]


def service_codes(protocol: NDArray[np.str_], port: NDArray[np.int64]) -> NDArray[np.int64]:
    """Stable code of each (protocol, destination port) pair."""
    return stable_codes(np.char.add(np.char.add(protocol.astype(np.str_), "/"), port.astype(str)))


def mix(*columns: NDArray[np.int64] | NDArray[np.uint64]) -> NDArray[np.uint64]:
    """A 64-bit hash of several integer columns (row-wise)."""
    out = np.full(len(columns[0]), 0x243F6A8885A308D3, dtype=np.uint64)
    with np.errstate(over="ignore"):
        for position, column in enumerate(columns, start=1):
            out ^= column.astype(np.uint64) + np.uint64(position * 0x9E3779B97F4A7C15 % 2**64)
            out *= np.uint64(0xBF58476D1CE4E5B9)
            out ^= out >> np.uint64(31)
    return out


def group_count(key: NDArray[np.uint64]) -> NDArray[np.int64]:
    """For each row, the number of rows sharing its key."""
    _, inverse, counts = np.unique(key, return_inverse=True, return_counts=True)
    return np.asarray(counts[inverse], dtype=np.int64)


def distinct_count(group: NDArray[np.uint64], value: NDArray[np.int64]) -> NDArray[np.int64]:
    """For each row, the number of distinct ``value`` among the rows of its group."""
    groups, inverse = np.unique(group, return_inverse=True)
    _, first = np.unique(mix(group, value), return_index=True)
    distinct = np.bincount(inverse[first], minlength=len(groups))
    return np.asarray(distinct[inverse], dtype=np.int64)


@dataclass(frozen=True, slots=True)
class Baseline:
    """Benign FIT shares of signatures and services (smoothed by half a row)."""

    signatures: tuple[NDArray[np.uint64], NDArray[np.int64]]
    services: tuple[NDArray[np.int64], NDArray[np.int64]]
    rows: int

    @classmethod
    def fit(cls, signature: NDArray[np.uint64], service: NDArray[np.int64]) -> "Baseline":
        """Count the keys of benign FIT flows."""
        s_values, s_counts = np.unique(signature, return_counts=True)
        v_values, v_counts = np.unique(service, return_counts=True)
        return cls((s_values, s_counts), (v_values, v_counts), len(signature))

    def share(
        self,
        table: tuple[NDArray[np.uint64] | NDArray[np.int64], NDArray[np.int64]],
        keys: NDArray[Any],
    ) -> NDArray[np.float64]:
        """Smoothed benign share of each key (unseen keys get half a row)."""
        values, counts = table
        position = np.minimum(np.searchsorted(values, keys), len(values) - 1)
        count = np.where(values[position] == keys, counts[position], 0)
        return (count + 0.5) / self.rows


def features(
    context: Context, signature: NDArray[np.uint64], baseline: Baseline
) -> dict[str, NDArray[np.float64]]:
    """Window features of every flow of one source file (see the module docstring)."""
    minute = (context.start // WINDOW_SECONDS).astype(np.int64)
    flows = group_count(minute.astype(np.uint64)).astype(np.float64)
    out: dict[str, NDArray[np.float64]] = {}
    for name, keys, table in (
        ("window_burst_signature", signature, baseline.signatures),
        ("window_burst_service", context.service, baseline.services),
    ):
        count = group_count(mix(minute, keys)).astype(np.float64)
        expected = baseline.share(table, keys) * flows
        out[name] = np.log((count + 1) / (expected + 1))
    if context.source is not None and context.destination is not None:
        by_source = mix(minute, context.source)
        by_destination = mix(minute, context.destination)
        out["window_source_rate"] = group_count(by_source).astype(np.float64)
        out["window_source_ports"] = distinct_count(by_source, context.port).astype(np.float64)
        out["window_source_hosts"] = distinct_count(by_source, context.destination).astype(
            np.float64
        )
        out["window_destination_sources"] = distinct_count(by_destination, context.source).astype(
            np.float64
        )
    return out
