"""Run the entity-path evaluation: ``python -m ml.evaluation.level3e {cidds,ctu13,ton_iot}``.

Annex H. ``ton_iot`` is independent: it runs **once**, only while the tree matches the
frozen manifest (``--freeze``, :func:`ml.evaluation.level3e.freeze.verify`), and a second
run is refused because the report folder exists (``ml/experiments/level3e_<name>``).
``cidds`` and ``ctu13`` are visible (development and regression only; ``--limit`` flows
and ``--networks`` select what runs). Datasets are read from ``ADIS_PUBLIC_DATASETS_DIR``.
"""

import argparse
import functools
import json
import sys
import time
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Final

from ml.datasets.benchmarks.prepare import public_root
from ml.evaluation.acceptance.recall import Instance, summarize
from ml.evaluation.level3.flows import FlowTable, read_cidds, read_ctu13, read_ton_iot
from ml.evaluation.level3e import freeze
from ml.evaluation.level3e.pipeline import ARMS, Dataset, run_arm, v6_comparison, windows
from ml.evaluation.level3e.protocol import Protocol
from packages.config import Environment, FeatureGeneratorSettings

RFC1918: Final = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
DATASETS: Final = {
    "cidds": Dataset("cidds", ("192.168.0.0/16",), unidirectional=True),
    "ctu13": Dataset("ctu13", ("147.32.0.0/16",)),
    "ton_iot": Dataset("ton_iot", RFC1918),
}
"""Annex H-a: each dataset's internal ranges (its documentation, else RFC 1918)."""
INDEPENDENT: Final = frozenset({"ton_iot"})
DEFAULT_FREEZE: Final = Path("ml/experiments/level3e_freeze/manifest.json")


def networks(dataset: str, limit: int | None) -> list[tuple[str, Callable[[], FlowTable]]]:
    """``(name, loader)`` of each network of ``dataset``."""
    root = public_root()
    if dataset == "ctu13":
        return [
            (path.name.split("-capture")[0], functools.partial(read_ctu13, path))
            for path in sorted((root / "ctu13").glob("botnet-*.binetflow"))
        ]
    if dataset == "ton_iot":
        files = sorted((root / "ton_iot" / "network").glob("Network_dataset_*.csv"))
        return [("ton_iot", functools.partial(read_ton_iot, files))]
    path = (
        root / "cidds_001" / "CIDDS-001" / "traffic" / "OpenStack" / "CIDDS-001-internal-week2.csv"
    )
    return [("cidds_internal_week2", functools.partial(read_cidds, path, limit=limit))]


def run_network(
    name: str,
    table: FlowTable,
    dataset: Dataset,
    protocol: Protocol,
    *,
    compare: bool,
) -> dict[str, Any]:
    """One network: windows, both arms of ``v7``, and the frozen ``v6`` comparison."""
    generator = FeatureGeneratorSettings.model_validate({"app_env": Environment.TEST})
    kept = windows(name, table, dataset, protocol, generator)
    report: dict[str, Any] = {"windows": kept.report, "arms": {}}
    if kept.periods is None:
        return report  # PERIOD_TOO_SMALL or no entity: a result
    for arm in ARMS:
        try:
            report["arms"][arm] = run_arm(name, kept, arm, protocol)
        except (ValueError, RuntimeError) as error:  # refusals are results
            report["arms"][arm] = {"arm": arm, "error": f"{type(error).__name__}: {error}"[:500]}
    if compare:
        periods = kept.periods
        del kept
        report["v6_sensor_scope"] = v6_comparison(name, table, periods)
    return report


def summary(reports: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Recall over every network (cluster = network), false incidents where a day exists."""
    found: dict[str, Any] = {}
    for arm in ARMS:
        instances = [
            Instance(family=family, cluster=name, detected=episode["detected"])
            for name, report in reports.items()
            for episode in report["arms"].get(arm, {}).get("episode_list", ())
            for family in episode["families"]
        ]
        daily = [
            report["arms"][arm]
            for report in reports.values()
            if report["arms"].get(arm, {}).get("daily_rates")
        ]
        days = sum(item["test_hours"] for item in daily) / 24
        found[arm] = {
            "recall": summarize(instances) if instances else None,
            "false_incidents_per_day": sum(item["false_incidents"] for item in daily) / days
            if days
            else None,
            "networks_with_daily_rates": len(daily),
            "comparison": {
                name: {
                    "v7_false_incidents": report["arms"].get(arm, {}).get("false_incidents"),
                    "v6_false_incidents": report.get("v6_sensor_scope", {})
                    .get("arms", {})
                    .get(arm, {})
                    .get("false_incidents"),
                }
                for name, report in reports.items()
            },
        }
    return found


def main(argv: Sequence[str] | None = None) -> int:
    """Run every network of the dataset and write the reports and the pooled summary."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("dataset", choices=sorted(DATASETS))
    parser.add_argument("--limit", type=int, default=300_000, help="cidds only: flows read")
    parser.add_argument("--networks", nargs="*", help="visible datasets only: networks to run")
    parser.add_argument("--no-v6", action="store_true", help="visible datasets only")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--freeze", type=Path, default=DEFAULT_FREEZE)
    args = parser.parse_args(argv)
    independent = args.dataset in INDEPENDENT
    out = args.out or Path(f"ml/experiments/level3e_{args.dataset}")
    if independent:
        if args.networks or args.no_v6:
            sys.stderr.write("an independent dataset runs whole, with the v6 comparison\n")
            return 2
        if out.exists():
            sys.stderr.write(f"{out} exists: the independent dataset has been run once already\n")
            return 3
        if not args.freeze.exists():
            sys.stderr.write(f"{args.freeze} is missing: annex H is not frozen\n")
            return 4
        changed = freeze.verify(json.loads(args.freeze.read_text(encoding="utf-8")))
        if changed:
            sys.stderr.write(
                "the tree differs from the frozen annex H: " + ", ".join(changed) + "\n"
            )
            return 4
    out.mkdir(parents=True, exist_ok=not independent)
    protocol = Protocol()
    dataset = DATASETS[args.dataset]
    reports: dict[str, dict[str, Any]] = {}
    for name, load in networks(args.dataset, args.limit):
        if args.networks and name not in args.networks:
            continue
        started = time.perf_counter()
        table = load()
        report = {"network": name, "unreadable_rows": table.unreadable} | run_network(
            name, table, dataset, protocol, compare=independent or not args.no_v6
        )
        del table
        report["seconds"] = round(time.perf_counter() - started, 1)
        reports[name] = report
        (out / f"{name}.json").write_text(
            json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8"
        )
        sys.stdout.write(json.dumps({"network": name, "seconds": report["seconds"]}) + "\n")
        sys.stdout.flush()
    pooled = summary(reports)
    (out / "summary.json").write_text(
        json.dumps(pooled, indent=2, default=str) + "\n", encoding="utf-8"
    )
    sys.stdout.write(json.dumps(pooled, default=str)[:2000] + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
