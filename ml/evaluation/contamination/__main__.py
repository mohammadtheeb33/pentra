"""Run the contamination experiment: ``python -m ml.evaluation.contamination <dataset>``.

Visible datasets only (``cidds``, ``ctu13``, and ``ton_iot`` after its one annex-H run).
The windows come from the level-3e window pass; ``--windows-cache`` keeps them in a file
(pickle, written by this command: load only a file you wrote) so a second experiment
skips the pass. Reports go to ``--out`` (one JSON per network). Datasets are read from
``ADIS_PUBLIC_DATASETS_DIR``.
"""

import argparse
import json
import pickle
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from ml.evaluation.contamination.experiment import FAMILIES, METHODS, Settings, pools, run
from ml.evaluation.level3e import __main__ as level3e
from ml.evaluation.level3e.pipeline import Windows, windows
from ml.evaluation.level3e.protocol import Protocol
from packages.config import Environment, FeatureGeneratorSettings

VISIBLE = ("cidds", "ctu13", "ton_iot")


def _windows(dataset: str, name: str, load: Any, cache: Path | None) -> Windows:  # noqa: ANN401 - loader
    if cache is not None and cache.exists():
        kept = pickle.loads(cache.read_bytes())  # noqa: S301 - a file this command wrote
        if not isinstance(kept, Windows):
            raise ValueError(f"{cache} does not hold level-3e windows")
        return kept
    generator = FeatureGeneratorSettings.model_validate({"app_env": Environment.TEST})
    table = load()
    kept = windows(name, table, level3e.DATASETS[dataset], Protocol(), generator)
    if cache is not None:
        cache.parent.mkdir(parents=True, exist_ok=True)
        cache.write_bytes(pickle.dumps(kept, protocol=pickle.HIGHEST_PROTOCOL))
    return kept


def main(argv: Sequence[str] | None = None) -> int:
    """Run the experiment on every selected network and write one report each."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("dataset", choices=VISIBLE)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--networks", nargs="*", help="networks to run (default: all)")
    parser.add_argument("--windows-cache", type=Path, help="one network only")
    parser.add_argument("--families", nargs="*", choices=FAMILIES, default=list(FAMILIES))
    parser.add_argument("--methods", nargs="*", choices=METHODS, default=list(METHODS))
    parser.add_argument("--rates", nargs="*", type=float)
    parser.add_argument("--limit", type=int, default=300_000, help="cidds only: flows read")
    args = parser.parse_args(argv)
    settings = Settings(rates=tuple(args.rates)) if args.rates else Settings()
    selected = [
        (name, load)
        for name, load in level3e.networks(args.dataset, args.limit)
        if not args.networks or name in args.networks
    ]
    if args.windows_cache is not None and len(selected) != 1:
        sys.stderr.write("--windows-cache needs exactly one network\n")
        return 2
    args.out.mkdir(parents=True, exist_ok=True)
    for name, load in selected:
        kept = _windows(args.dataset, name, load, args.windows_cache)
        if kept.periods is None:
            report: dict[str, Any] = {"network": name, "refusal": kept.report.get("refusal")}
        else:

            def progress(row: Any, network: str = name) -> None:  # noqa: ANN401 - a result row
                sys.stdout.write(json.dumps({"network": network, **row}, default=str)[:600] + "\n")
                sys.stdout.flush()

            report = {"network": name} | run(
                pools(kept, settings),
                settings,
                families=args.families,
                methods=args.methods,
                progress=progress,
            )
        (args.out / f"{name}.json").write_text(
            json.dumps(report, indent=2, default=str) + "\n", encoding="utf-8"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
