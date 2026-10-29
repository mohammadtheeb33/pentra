"""Incident-level view of the zero-day results: one alert per (key, minute) group.

An operator does not read flows; they read incidents. This module regroups the frozen
``stacked`` decisions of ``zero_day`` (recomputed from the ``--dump`` evidence and checked
against the published flow-level recall, so nothing is retuned) into incidents:

* the **key** is the flow's source address when the dataset has addresses, else its
  (protocol, destination port) service; the window is the tumbling minute of its start;
* an **attack episode** is a group holding at least one TEST row of the held-out
  category; it is **detected** when at least one of those rows is flagged;
* a **false incident** is a group with flagged rows and no held-out row;
* pooled like the flow-level F1: ``TP = Σ detected``, ``FN = Σ missed`` over folds,
  ``FP = mean false incidents per fold`` (one benign stream, every fold's attacks).

TEST is a 20% hash sample of each stream, so groups hold fewer flows than in the full
stream: false incidents are a lower bound on group count per flagged flow and an upper
bound on how much grouping compresses alerts. Reports say so.
"""

import argparse
import json
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final

import numpy as np
from numpy.typing import NDArray

from ml.evaluation.detection import windows, zero_day

BUDGETS: Final = zero_day.BUDGETS


@dataclass(frozen=True, slots=True)
class IncidentCounts:
    """One fold's incident outcome."""

    episodes: int
    detected: int
    false_incidents: int
    flagged_benign_flows: int


def group_codes(key: NDArray[np.int64], start: NDArray[np.int64]) -> NDArray[np.uint64]:
    """The (key, minute) group of every flow."""
    return windows.mix(key, start // windows.WINDOW_SECONDS)


def incident_counts(
    flagged: NDArray[np.bool_], held: NDArray[np.bool_], group: NDArray[np.uint64]
) -> IncidentCounts:
    """Episodes of ``held`` rows, the detected ones, and groups flagged without them.

    Rows that are neither held out nor flagged do not matter; ``group`` is row-aligned.
    """
    held_groups = np.unique(group[held])
    detected_groups = np.unique(group[held & flagged])
    flagged_groups = np.unique(group[flagged])
    false_groups = np.setdiff1d(flagged_groups, held_groups, assume_unique=True)
    return IncidentCounts(
        episodes=len(held_groups),
        detected=len(detected_groups),
        false_incidents=len(false_groups),
        flagged_benign_flows=int(np.sum(flagged & ~held)),
    )


def summarize_incidents(folds: dict[str, IncidentCounts], active_hours: float) -> dict[str, Any]:
    """Pooled episode recall, false incidents, precision and F1 over folds."""
    episodes = sum(c.episodes for c in folds.values())
    detected = sum(c.detected for c in folds.values())
    false_incidents = float(np.mean([c.false_incidents for c in folds.values()]))
    flagged = float(np.mean([c.flagged_benign_flows for c in folds.values()]))
    precision = detected / max(detected + false_incidents, 1e-9)
    recall = detected / max(episodes, 1)
    return {
        "episode_recall": recall,
        "episode_recall_macro": float(
            np.mean([c.detected / c.episodes for c in folds.values() if c.episodes])
        ),
        "false_incidents_mean": false_incidents,
        "false_incidents_per_hour": false_incidents / max(active_hours, 1e-9),
        "flagged_benign_flows_mean": flagged,
        "benign_flows_per_false_incident": flagged / max(false_incidents, 1e-9),
        "precision": precision,
        "f1": 2 * precision * recall / max(precision + recall, 1e-9),
        "episodes": episodes,
        "per_category": {
            k: {
                "episodes": c.episodes,
                "detected": c.detected,
                "false_incidents": c.false_incidents,
            }
            for k, c in folds.items()
        },
    }


def grouped_test_rows(name: str) -> tuple[zero_day.Part, NDArray[np.int64], NDArray[np.int64], str]:
    """TEST rows (in ``zero_day`` order) with each row's group key, start and key kind."""
    spec = zero_day.DATASETS[name]
    test = zero_day.load(name, spec.test, spec.test_buckets, None, 3)
    if test.origin is None:
        raise ValueError("TEST rows without origin")
    contexts = [zero_day.stream_context(source) for source in spec.test]
    by_address = all(c.source is not None for c in contexts)
    position = test.origin >> np.int64(32)
    row = test.origin & np.int64(0xFFFFFFFF)
    key = np.empty(len(test), dtype=np.int64)
    start = np.empty(len(test), dtype=np.int64)
    for p, context in enumerate(contexts):
        mask = position == p
        column = context.source if by_address and context.source is not None else context.service
        key[mask] = column[row[mask]]
        start[mask] = context.start[row[mask]]
    return test, key, start, "source address" if by_address else "service"


def stacked_flags(
    dump: np.lib.npyio.NpzFile, name: str, published: dict[str, Any]
) -> dict[str, dict[str, NDArray[np.bool_]]]:
    """Per budget and held-out category, the frozen ``stacked`` decision on TEST.

    Recomputed from the dumped evidence with ``zero_day.stacked``; raises when a fold's
    recall differs from the published result (the recomputation must be exact).
    """
    val_category = dump["val_category"]
    test_category = dump["test_category"]
    detectors = sorted(k[len("val__") :] for k in dump.files if k.startswith("val__"))
    ev_val = {d: dump[f"val__{d}"].astype(np.float64) for d in detectors}
    ev_test = {d: dump[f"test__{d}"].astype(np.float64) for d in detectors}
    val = zero_day.Part(
        np.empty((len(val_category), 0), dtype=np.float32),
        val_category,
        val_category,
        val_category,
    )
    calibrate = zero_day.calibration_half(val) & (val_category == "benign")
    categories = sorted(c for c in np.unique(test_category) if c != "benign")
    folds = published["leave_one_category_out"]["folds"]
    out: dict[str, dict[str, NDArray[np.bool_]]] = {str(b): {} for b in BUDGETS}
    for held in categories:
        known = [c for c in categories if c != held]
        x_val = dump[f"supval__{held}"].astype(np.float64)
        x_test = dump[f"suptest__{held}"].astype(np.float64)
        z_val, z_test = zero_day.stacked(ev_val, ev_test, x_val, x_test, val, known)
        for budget in BUDGETS:
            flagged = z_test > zero_day.threshold(z_val[calibrate], budget)
            recall = float(np.mean(flagged[test_category == held]))
            expected = folds[held][str(budget)]["stacked"]["recall"]
            if abs(recall - expected) > 1e-9:
                raise ValueError(f"{name} {held} @{budget}: recomputed {recall} != {expected}")
            out[str(budget)][held] = flagged
    return out


def evaluate(name: str, tag: str) -> dict[str, Any]:
    """Incident-level results of the ``stacked`` rule for one dumped run."""
    published = json.loads((zero_day.OUT / f"{name}.{tag}.json").read_text())
    test, key, start, kind = grouped_test_rows(name)
    with np.load(zero_day.OUT / "cache" / f"{name}.{tag}.npz") as dump:
        if not np.array_equal(dump["test_category"], test.category):
            raise ValueError(f"{name}: dumped TEST rows do not match the reloaded TEST rows")
        flags = stacked_flags(dump, name, published)
    group = group_codes(key, start)
    benign = test.category == "benign"
    active_hours = float(len(np.unique(start[benign] // 3600)))
    report: dict[str, Any] = {
        "dataset": name,
        "tag": tag,
        "group_key": kind,
        "window_seconds": windows.WINDOW_SECONDS,
        "active_hours": active_hours,
        "budgets": {},
    }
    for budget, per_held in flags.items():
        counts = {}
        for held, flagged in per_held.items():
            mine = benign | (test.category == held)
            counts[held] = incident_counts(flagged[mine], test.category[mine] == held, group[mine])
        report["budgets"][budget] = summarize_incidents(counts, active_hours) | {
            "flow_level": {
                k: published["leave_one_category_out"]["stacked"][budget][k]
                for k in ("recall_row_weighted", "fpr", "f1")
            }
        }
    return report


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("runs", nargs="+", help="dumped runs as name.tag, e.g. unsw_nb15.confirm")
    args = parser.parse_args(argv)
    for run in args.runs:
        name, tag = run.split(".", 1)
        report = evaluate(name, tag)
        path = zero_day.OUT / f"{name}.{tag}.incidents.json"
        path.write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n")
        for budget, result in report["budgets"].items():
            print(  # noqa: T201
                run,
                budget,
                json.dumps({k: v for k, v in result.items() if k != "per_category"}),
                flush=True,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
