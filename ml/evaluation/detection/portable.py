"""The general known-threat path: a classifier on flow fields the agent sends (Step 2.13-b).

Pre-registration annex F-d (frozen before this ran). Can a model trained on one public
dataset recognize attacks on another network from only what ADIS's agent puts in a flow
event: the destination port and the bytes each way (CICFlowMeter ``Destination Port``,
``Total Length of Fwd Packets``, ``Total Length of Bwd Packets``)?

* pairs: CICIDS-2017 → CSE-CIC-IDS2018 and CSE-CIC-IDS2018 → CICIDS-2017;
* FIT and SELECT from the source dataset with the hash buckets of
  :mod:`ml.evaluation.detection.supervised` (0-59, 60-79); the threshold on SELECT
  (highest F1 with FPR below 5%); TEST is every row of the other dataset, scored once;
* success: F1 ≥ 0.85 **and** FPR < 5% on TEST in **both** pairs. Then a flow-feature path
  is built in the agent later; otherwise it is not, and the decision is documented.

Usage: ``python -m ml.evaluation.detection.portable`` with ``ADIS_PUBLIC_DATASETS_DIR``
set. Results: ``ml/experiments/portable_20261114``. One run; published as is.
"""

import argparse
import json
import time
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import numpy as np
from numpy.typing import NDArray

from ml.datasets.benchmarks import cicids2017
from ml.evaluation.detection.improvement import metrics
from ml.evaluation.detection.supervised import (
    CIC,
    CSE,
    FIT_CAP,
    STOP_CAP,
    Source,
    _gather,
    _rows,
    cached,
)
from packages.supervised import (
    SupervisedModel,
    SupervisedParameters,
    TabularSchema,
    Targets,
    select_operating_point,
)

OUT: Final = Path("ml/experiments/portable_20261114")
PORTABLE: Final = (
    "Destination Port",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
)
"""The only per-flow quantities the agent's canonical flow carries (dst_port, bytes)."""
COLUMNS: Final = tuple(cicids2017.FEATURES.index(name) for name in PORTABLE)
FIT_BUCKETS: Final = range(0, 60)
SELECT_BUCKETS: Final = range(60, 80)
PAIRS: Final[dict[str, tuple[tuple[Source, ...], tuple[Source, ...]]]] = {
    "cicids2017_to_cse_cic_ids2018": (CIC, CSE),
    "cse_cic_ids2018_to_cicids2017": (CSE, CIC),
}
SUCCESS: Final = {"f1_min": 0.85, "fpr_max": 0.05}


def _portable(numeric: NDArray[np.floating]) -> NDArray[np.float64]:
    return np.asarray(numeric[:, COLUMNS], dtype=np.float64)


def _all(
    sources: Sequence[Source], buckets: range | None
) -> tuple[NDArray[np.float64], NDArray[np.int8], NDArray[np.str_]]:
    """Every row of ``buckets`` (all rows when None), portable columns only."""
    xs, ys, families = [], [], []
    for source in sources:
        rows = _rows(source, buckets)
        with np.load(cached(source)) as data:
            xs.append(_portable(data["numeric"][rows]))
            ys.append(data["binary"][rows])
            families.append(data["family"][rows])
    return np.concatenate(xs), np.concatenate(ys), np.concatenate(families)


def run(name: str, train: Sequence[Source], test: Sequence[Source]) -> dict[str, Any]:
    """One pair of the pre-registered protocol."""
    started = time.perf_counter()
    schema = TabularSchema(numeric=PORTABLE)
    fit_numeric, _fit_cat, fit_y, fit_family = _gather(train, FIT_BUCKETS, FIT_CAP, salt=1)
    stop_numeric, _stop_cat, stop_y, _stop_family = _gather(train, SELECT_BUCKETS, STOP_CAP, salt=2)
    model = SupervisedModel.fit(
        schema,
        schema.encode(_portable(fit_numeric)),
        fit_y,
        schema.encode(_portable(stop_numeric)),
        stop_y,
        model_version="portable-v1",
        parameters=SupervisedParameters(),
        description="annex F-d: destination port and bytes each way only",
    )
    select_x, select_y, select_family = _all(train, SELECT_BUCKETS)
    select_scores = model.predict_proba(schema.encode(select_x))
    point = select_operating_point(
        select_scores, select_y, Targets(recall_min=0.0, fpr_max=SUCCESS["fpr_max"], f1_min=0.0)
    )
    test_x, test_y, test_family = _all(test, None)
    test_scores = model.predict_proba(schema.encode(test_x))
    measured = metrics(test_scores, test_y, test_family, point.threshold)
    passed = measured["f1"] >= SUCCESS["f1_min"] and measured["fpr"] < SUCCESS["fpr_max"]
    return {
        "experiment": name,
        "at": datetime.now(UTC).isoformat(),
        "features": list(PORTABLE),
        "train_sources": [source.name for source in train],
        "test_sources": [source.name for source in test],
        "fit_rows_sampled": len(fit_y),
        "fit_families": sorted({str(value) for value in np.unique(fit_family)}),
        "select": {
            "rows": len(select_y),
            "operating_point": point.model_dump(mode="json"),
            "metrics": metrics(select_scores, select_y, select_family, point.threshold),
        },
        "test": measured,
        "success_criterion": SUCCESS,
        "passed": passed,
        "top_features": model.importance(3),
        "seconds": round(time.perf_counter() - started, 1),
    }


def main(argv: Sequence[str] | None = None) -> int:
    """Run both pairs and write each report and the decision."""
    argparse.ArgumentParser(description=__doc__.split("\n\n")[0]).parse_args(argv)
    OUT.mkdir(parents=True, exist_ok=True)
    reports = {}
    for name, (train, test) in PAIRS.items():
        print(f"{name}: running", flush=True)  # noqa: T201
        report = run(name, train, test)
        reports[name] = report
        (OUT / f"{name}.json").write_text(
            json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8"
        )
        test_metrics = report["test"]
        print(  # noqa: T201
            f"{name}: F1 {test_metrics['f1']:.3f} FPR {test_metrics['fpr']:.3%} "
            f"recall {test_metrics['recall']:.3f} passed={report['passed']}",
            flush=True,
        )
    decision = {
        "criterion": "F1 >= 0.85 and FPR < 5% on TEST in both pairs (annex F-d)",
        "pairs": {name: report["passed"] for name, report in reports.items()},
        "build_agent_flow_path": all(report["passed"] for report in reports.values()),
    }
    (OUT / "decision.json").write_text(json.dumps(decision, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(decision), flush=True)  # noqa: T201
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
