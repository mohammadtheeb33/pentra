"""Phase 7.2 detection evaluation: python -m ml.evaluation.detection {validate,test}.

- ``validate --dataset D``: train on the permitted partitions, score validation, derive
  every operating point, save artifacts and write ``validation.json`` and the freeze
  manifest ``freeze.json`` (refused if one exists: a frozen candidate is never replaced).
- ``test --dataset D``: read the locked test once for the frozen candidate and write
  ``test.json``. A second read is refused; ``--force`` reads anyway and records the
  candidate as invalidated in the ledger.
- ``recompute --dataset D [--of validate|test]``: recompute the report's measures from
  the saved score arrays and the freeze, and compare them with the stored report (exit 1
  on any difference). It reads no dataset.

Defaults: reports in ``ml/experiments/phase7/detection``, artifacts and score arrays in
``ml/experiments/phase7/cache`` (not committed), dataset manifests from Step 7.1 in
``ml/experiments/phase7/datasets``. Public copies come from ``ADIS_PUBLIC_DATASETS_DIR``.

Exit codes: 0 success, 2 error, 3 refused by the locked-test policy.
"""

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from ml.datasets.benchmarks.common import DatasetError
from ml.evaluation.detection import runner
from ml.evaluation.detection.freeze import LockedTestError
from ml.evaluation.detection.lab import default_policy

DATASETS = ("adis_lab_v1", "nsl_kdd", "cicids2017")
_ROOT = Path("ml/experiments/phase7")


def main(argv: Sequence[str] | None = None) -> int:
    """Run one stage for one dataset; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("stage", choices=("validate", "test", "recompute"))
    parser.add_argument("--of", choices=("validate", "test"), default="test")
    parser.add_argument("--dataset", choices=DATASETS, required=True)
    parser.add_argument("--out", type=Path, default=_ROOT / "detection")
    parser.add_argument("--cache", type=Path, default=_ROOT / "cache")
    parser.add_argument("--datasets", type=Path, default=_ROOT / "datasets")
    parser.add_argument("--force", action="store_true", help="Re-read and invalidate")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING)
    paths = runner.Paths(out=args.out, cache=args.cache, datasets=args.datasets)
    policy = default_policy()
    try:
        if args.stage == "recompute":
            same = runner.recompute(paths, args.dataset, args.of)
            for detector, equal in same.items():
                verdict = "identical" if equal else "DIFFERENT"
                print(f"{args.dataset}/{args.of}/{detector}: {verdict}")  # noqa: T201
            return 0 if all(same.values()) else 1
        if args.stage == "validate":
            validate = {
                "adis_lab_v1": runner.validate_lab,
                "nsl_kdd": runner.validate_nsl_kdd,
                "cicids2017": runner.validate_cicids2017,
            }[args.dataset]
            digest = validate(paths, policy)
            print(f"{args.dataset}: frozen, freeze.json sha256 {digest}")  # noqa: T201
            return 0
        locked = {
            "adis_lab_v1": runner.locked_test_lab,
            "nsl_kdd": runner.locked_test_nsl_kdd,
            "cicids2017": runner.locked_test_cicids2017,
        }[args.dataset]
        report = locked(paths, policy, force=args.force)
        print(  # noqa: T201
            f"{args.dataset}: locked test evaluated ({report['ledger_status']}), "
            f"scores sha256 {report['scores_sha256']}"
        )
        return 0
    except LockedTestError as error:
        print(f"refused: {error}", file=sys.stderr)  # noqa: T201
        return 3
    except (DatasetError, ValueError, OSError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)  # noqa: T201
        return 2


if __name__ == "__main__":
    sys.exit(main())
