"""Run the level-3 evaluation: ``python -m ml.evaluation.level3 {cidds,ctu13,ton_iot}``.

Annex G. ``ctu13`` and ``ton_iot`` are the independent datasets: each runs **once**; a
second run is refused because the report folder exists (``ml/experiments/level3_<name>``).
``cidds`` is a visible dataset used only to test this path (``--limit`` flows).
Datasets are read from ``ADIS_PUBLIC_DATASETS_DIR``.
"""

import argparse
import json
import sys
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ml.datasets.benchmarks.prepare import public_root
from ml.evaluation.acceptance.recall import Instance, summarize
from ml.evaluation.level3.flows import FlowTable, read_cidds, read_ctu13, read_ton_iot
from ml.evaluation.level3.pipeline import ARMS, Protocol, features, run_arm


def networks(dataset: str, limit: int | None) -> list[tuple[str, Any]]:
    """``(name, loader)`` of each network of ``dataset``."""
    root = public_root()
    if dataset == "ctu13":
        return [
            (path.name.split("-capture")[0], lambda path=path: read_ctu13(path))
            for path in sorted((root / "ctu13").glob("botnet-*.binetflow"))
        ]
    if dataset == "ton_iot":
        files = sorted((root / "ton_iot" / "network").glob("Network_dataset_*.csv"))
        return [("ton_iot", lambda: read_ton_iot(files))]
    path = (
        root / "cidds_001" / "CIDDS-001" / "traffic" / "OpenStack" / "CIDDS-001-internal-week2.csv"
    )
    return [("cidds_internal_week2", lambda: read_cidds(path, limit=limit))]


def main(argv: Sequence[str] | None = None) -> int:
    """Run every network of the dataset and write the reports and the pooled summary."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("dataset", choices=("cidds", "ctu13", "ton_iot"))
    parser.add_argument("--limit", type=int, default=300_000, help="cidds only: flows read")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args(argv)
    out = args.out or Path(f"ml/experiments/level3_{args.dataset}")
    if args.dataset != "cidds" and out.exists():
        sys.stderr.write(f"{out} exists: the independent dataset has been run once already\n")
        return 3
    out.mkdir(parents=True, exist_ok=args.dataset == "cidds")
    protocol = Protocol()
    instances: dict[str, list[Instance]] = {arm: [] for arm in ARMS}
    pooled: dict[str, dict[str, float]] = {
        arm: {"false": 0.0, "days": 0.0, "benign": 0, "alerts": 0} for arm in ARMS
    }
    for name, load in networks(args.dataset, args.limit):
        started = time.perf_counter()
        table: FlowTable = load()
        unreadable = table.unreadable
        kept = features(name, table, protocol)
        del table
        report: dict[str, Any] = {
            "network": name,
            "flows": kept.flows,
            "stride": kept.stride,
            "skipped_vectors": kept.skipped,
            "invalid_events": kept.invalid,
            "dropped_details": kept.dropped,
            "incomplete_vectors": kept.incomplete,
            "unreadable_rows": unreadable,
            "feature_seconds": round(kept.seconds, 1),
            "periods": {
                key: [value[0].isoformat(), value[1].isoformat()]
                for key, value in kept.bounds.items()
            },
            "arms": {},
        }
        for arm in ARMS:
            try:
                result = run_arm(name, kept, arm, protocol)
            except (ValueError, RuntimeError) as error:  # refusals are results
                result = {"arm": arm, "error": f"{type(error).__name__}: {error}"[:500]}
            report["arms"][arm] = result
            if "episode_list" in result:
                for episode in result["episode_list"]:
                    for family in episode["families"]:
                        instances[arm].append(
                            Instance(family=family, cluster=name, detected=episode["detected"])
                        )
                pooled[arm]["false"] += result["false_incidents"]
                pooled[arm]["days"] += result["test_days"]
                if result["benign_medium_share"] is not None:
                    pooled[arm]["benign"] += result["benign_vectors"]
                    pooled[arm]["alerts"] += round(
                        result["benign_medium_share"] * result["benign_vectors"]
                    )
        report["seconds"] = round(time.perf_counter() - started, 1)
        (out / f"{name}.json").write_text(
            json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8"
        )
        sys.stdout.write(
            json.dumps({"network": name, "flows": kept.flows, "seconds": report["seconds"]}) + "\n"
        )
        sys.stdout.flush()
    summary = {
        arm: {
            "recall": summarize(instances[arm]) if instances[arm] else None,
            "false_incidents_per_day": pooled[arm]["false"] / pooled[arm]["days"]
            if pooled[arm]["days"]
            else None,
            "benign_medium_share": pooled[arm]["alerts"] / pooled[arm]["benign"]
            if pooled[arm]["benign"]
            else None,
        }
        for arm in ARMS
    }
    (out / "summary.json").write_text(
        json.dumps(summary, indent=2, default=str) + "\n", encoding="utf-8"
    )
    sys.stdout.write(json.dumps(summary, default=str)[:2000] + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
