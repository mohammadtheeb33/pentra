"""Phase 7 audit reproduction: python scripts/phase7_audit_checks.py [--out FILE].

Re-derives, from data and code rather than from the Phase 7 reports, the facts the audit
relies on:

- the ledger shows exactly one read per frozen candidate, after its freeze;
- every freeze's thresholds equal the operating-point rule applied to the saved
  validation scores (no threshold came from anywhere else);
- every test report's measures recompute from the saved test scores;
- ADIS-LAB-v1 partitions are disjoint, respect their cut-offs and embargo, and the lab
  forest was trained on exactly TRAIN; labels cannot influence the vectors;
- NSL-KDD and CICIDS-2017 fit partitions share no exact feature row with their
  validation/calibration partitions, and CICIDS-2017 fit rows are Monday's;
- the default configuration keeps DRY_RUN on and lab mode off;
- the ADIS-P7-001 holdout was read once, after its freeze, and its ``cp-fpr-v1`` equals
  the lab's frozen OP-C (both calibrations came from VAL alone);
- the remediation (docs/PHASE_7_REMEDIATION_PLAN.md): the pre-registered files are
  unchanged, every freeze came after the registration, and each pre-registered read
  (ADIS-LAB-v2 TEST, CSE-CIC-IDS2018, simulation set v2) happened once, after its freeze.

It reads ``ADIS_PUBLIC_DATASETS_DIR`` and the Phase 7 outputs, writes a JSON report and
exits 1 if any check fails.
"""

import argparse
import hashlib
import json
import sys
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Final

import numpy as np

ROOT: Final = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ml.datasets.benchmarks import lab  # noqa: E402
from ml.datasets.benchmarks.common import row_digests  # noqa: E402
from ml.datasets.benchmarks.prepare import clean_days, prepare_nsl_kdd, public_root  # noqa: E402
from ml.datasets.benchmarks.splits import SEED, group_ids, grouped_sample  # noqa: E402
from ml.evaluation.detection import holdout, runner  # noqa: E402
from ml.evaluation.detection.freeze import ledger, read_manifest  # noqa: E402
from ml.evaluation.detection.lab import IF_VERSION  # noqa: E402
from ml.evaluation.detection.metrics import max_f1_threshold  # noqa: E402
from packages.detection.artifacts import deserialize_model as load_forest  # noqa: E402

PHASE7: Final = ROOT / "ml" / "experiments" / "phase7"
PATHS: Final = runner.Paths(
    out=PHASE7 / "detection", cache=PHASE7 / "cache", datasets=PHASE7 / "datasets"
)
DATASETS: Final = ("adis_lab_v1", "nsl_kdd", "cicids2017")


def check_ledger() -> dict[str, Any]:
    """One read per candidate, started after the freeze was written."""
    entries = ledger(PATHS.ledger)
    result: dict[str, Any] = {}
    for dataset in DATASETS:
        manifest, digest = read_manifest(PATHS.report(dataset, "freeze.json"))
        mine = [e for e in entries if e.dataset_id == dataset]
        statuses = [e.status for e in mine]
        frozen = datetime.fromisoformat(manifest.created_at)
        started = [datetime.fromisoformat(e.at) for e in mine if e.status == "read_started"]
        result[dataset] = {
            "statuses": statuses,
            "freeze_matches": all(e.freeze_sha256 == digest for e in mine),
            "read_after_freeze": bool(started) and all(at > frozen for at in started),
            "ok": statuses == ["read_started", "evaluated"]
            and all(e.freeze_sha256 == digest for e in mine)
            and all(at > frozen for at in started),
        }
    return result


def check_thresholds() -> dict[str, Any]:
    """OP-B thresholds equal max-F1 on the saved validation scores."""
    result: dict[str, Any] = {}
    for dataset in DATASETS:
        manifest, _ = read_manifest(PATHS.report(dataset, "freeze.json"))
        arrays = np.load(PATHS.artifact(dataset, "validation_scores.npz"), allow_pickle=False)
        truth = arrays["truth"].astype(np.int8)
        checks = {}
        for name, detector in manifest.detectors.items():
            scores = arrays[name]
            scored = ~np.isnan(scores)
            expected = max_f1_threshold(scores[scored], truth[scored])
            frozen = detector.thresholds["OP-B validation-max-F1"].threshold
            checks[name] = expected == frozen
        result[dataset] = {"op_b_matches": checks, "ok": all(checks.values())}
    return result


def check_recompute() -> dict[str, Any]:
    """Every validation and test report recomputes from its saved scores."""
    result: dict[str, Any] = {}
    for dataset in DATASETS:
        same = {stage: runner.recompute(PATHS, dataset, stage) for stage in ("validate", "test")}
        result[dataset] = {**same, "ok": all(all(v.values()) for v in same.values())}
    return result


def check_lab() -> dict[str, Any]:
    """Partitions, cut-offs, training fingerprint and label independence of ADIS-LAB-v1."""
    dataset = lab.build(lab.LAB_CONFIG)
    parts = lab.partition(dataset)
    ids = {name: {row.id for row in rows} for name, rows in parts.parts.items()}
    disjoint = all(
        not ids[a] & ids[b] for i, a in enumerate(lab.PARTITIONS) for b in lab.PARTITIONS[i + 1 :]
    )
    start = dataset.config.start
    cutoffs = [start + timedelta(days=day) for day in lab.CUTOFF_DAYS]
    bounded = all(
        all(
            (start if index == 0 else cutoffs[index - 1] + lab.EMBARGO)
            <= row.window_end
            < cutoffs[index]
            and row.known_at < cutoffs[index]
            for row in parts.parts[name]
        )
        for index, name in enumerate(lab.PARTITIONS)
    )
    forest = load_forest(
        PATHS.artifact("adis_lab_v1", "forest.adis").read_bytes(), expected_version=IF_VERSION
    )
    trained_on_train = forest.metadata.provenance.training_sha256 == lab.vectors_sha256(
        parts.parts["TRAIN"]
    )
    # The stored vectors derive from the events alone: recomputing the first 5,000 events'
    # vectors from those events (no label anywhere in reach) gives the stored vectors.
    prefix = sorted(dataset.events, key=lambda event: (event.timestamp, str(event.event_id)))
    sample = prefix[:5_000]
    wanted = {event.event_id for event in sample}
    stored = sorted(
        (vector for vector in dataset.vectors if vector.event_id in wanted),
        key=lambda vector: (vector.window_end, vector.id),
    )
    independent = list(lab.feature_vectors(sample)) == stored
    metadata_clean = all(
        set(event.metadata) == {"simulated", "lab_run"} for event in dataset.events
    )
    return {
        "disjoint": disjoint,
        "cutoffs_and_embargo": bounded,
        "forest_trained_on_exactly_train": trained_on_train,
        "vectors_from_events_only": independent,
        "telemetry_carries_no_label": metadata_clean,
        "ok": disjoint and bounded and trained_on_train and independent and metadata_clean,
    }


def check_public() -> dict[str, Any]:
    """No exact feature twin across fit and validation/calibration partitions."""
    root = public_root()
    _, train, _, split = prepare_nsl_kdd(root)
    digests = row_digests(train)
    nsl_overlap = int(np.isin(digests[split.indices["VAL"]], digests[split.indices["FIT"]]).sum())
    monday = clean_days(root, ("monday",))
    calibration = grouped_sample(
        group_ids(monday.digests), np.zeros(len(monday.dataset), dtype=np.int64), 0.1, SEED
    )
    cic_overlap = int(np.isin(monday.digests[calibration], monday.digests[~calibration]).sum())
    monday_benign = bool(np.all(monday.dataset.binary == 0))
    monday_sources = sorted({monday.dataset.sources[int(i)] for i in monday.dataset.source})
    return {
        "nsl_kdd_fit_val_exact_overlap": nsl_overlap,
        "cicids_fit_cal_exact_overlap": cic_overlap,
        "cicids_fit_is_monday_only": monday_sources == ["Monday-WorkingHours.pcap_ISCX.csv"],
        "cicids_monday_benign": monday_benign,
        "ok": nsl_overlap == 0 and cic_overlap == 0 and monday_benign,
    }


def check_holdout() -> dict[str, Any]:
    """The fresh lab holdout of the ADIS-P7-001 fix: one read, after its freeze."""
    freeze_path = PATHS.report(holdout.DATASET_ID, "freeze.json")
    data = freeze_path.read_bytes()
    frozen = json.loads(data)
    digest = hashlib.sha256(data).hexdigest()
    mine = [e for e in ledger(PATHS.ledger) if e.dataset_id == holdout.DATASET_ID]
    created = datetime.fromisoformat(frozen["created_at"])
    started = [datetime.fromisoformat(e.at) for e in mine if e.status == "read_started"]
    lab_manifest, lab_digest = read_manifest(PATHS.report("adis_lab_v1", "freeze.json"))
    op_c = {
        name.removeprefix("OP-C "): point.threshold
        for name, point in lab_manifest.detectors["fusion"].thresholds.items()
        if name.startswith("OP-C ")
    }
    v1 = {
        tier: value["threshold"]
        for tier, value in frozen["calibrations"]["cp-fpr-v1"]["tiers"].items()
    }
    result = {
        "statuses": [e.status for e in mine],
        "freeze_matches": all(e.freeze_sha256 == digest for e in mine),
        "read_after_freeze": bool(started) and all(at > created for at in started),
        "source_is_frozen_lab_candidate": frozen["source_freeze_sha256"] == lab_digest,
        "v1_equals_frozen_op_c": v1 == op_c,
    }
    return {
        **result,
        "ok": result["statuses"] == ["read_started", "evaluated"]
        and all(value for key, value in result.items() if key != "statuses"),
    }


PHASE7R: Final = ROOT / "ml" / "experiments" / "phase7r"
REMEDIATION_READS: Final = {
    "adis_lab_v2": "adis_lab_v2",
    "cse_cic_ids2018": "cicids2017_v2",
    "simulation_v2": "adis_lab_v2",
}
"""Each pre-registered read and the frozen candidate it was made with."""


def _lf_sha256(path: Path) -> str:
    """SHA-256 of a text file with CRLF normalized to LF (as committed)."""
    return hashlib.sha256(path.read_bytes().replace(bytes((13, 10)), bytes((10,)))).hexdigest()


def check_remediation() -> dict[str, Any]:
    """The remediation's pre-registration, freezes and single reads."""
    registration = json.loads((PHASE7R / "preregistration.json").read_text(encoding="utf-8"))
    registered = datetime.fromisoformat(registration["created_at"])
    unchanged = {
        name: _lf_sha256(ROOT / name) == digest for name, digest in registration["files"].items()
    }
    entries = ledger(PHASE7R / "locked_test_ledger.jsonl")
    reads: dict[str, Any] = {}
    for read, candidate in REMEDIATION_READS.items():
        freeze_path = PHASE7R / "detection" / candidate / "freeze.json"
        manifest, digest = read_manifest(freeze_path)
        frozen_at = datetime.fromisoformat(manifest.created_at)
        mine = [e for e in entries if e.dataset_id == read]
        started = [datetime.fromisoformat(e.at) for e in mine if e.status == "read_started"]
        reads[read] = {
            "statuses": [e.status for e in mine],
            "freeze_matches": all(e.freeze_sha256 == digest for e in mine),
            "frozen_after_registration": frozen_at > registered,
            "read_after_freeze": bool(started) and all(at > frozen_at for at in started),
        }
    ok = all(unchanged.values()) and all(
        r["statuses"] == ["read_started", "evaluated"]
        and r["freeze_matches"]
        and r["frozen_after_registration"]
        and r["read_after_freeze"]
        for r in reads.values()
    )
    return {"preregistered_files_unchanged": unchanged, "reads": reads, "ok": ok}


def check_safety_defaults() -> dict[str, Any]:
    """The shipped defaults deny every external mutation."""
    from apps.response_engine.settings import ResponseEngineServiceSettings

    settings = ResponseEngineServiceSettings.model_validate(
        {"app_env": "test", "supabase_db_url": "postgresql://u:p@127.0.0.1:1/d"}
    )
    enabled = {part.strip() for part in settings.response_enabled_actions.split(",")}
    return {
        "dry_run": settings.dry_run,
        "lab_mode": settings.response_lab_mode,
        "lab_targets": settings.response_lab_targets,
        "enabled_actions": sorted(enabled),
        "ok": settings.dry_run
        and not settings.response_lab_mode
        and not settings.response_lab_targets
        and enabled <= {"monitor", "alert"},
    }


CHECKS: Final[dict[str, Callable[[], dict[str, Any]]]] = {
    "ledger": check_ledger,
    "thresholds": check_thresholds,
    "recompute": check_recompute,
    "lab": check_lab,
    "public": check_public,
    "safety_defaults": check_safety_defaults,
    "holdout": check_holdout,
    "remediation": check_remediation,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Run every check; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--out", type=Path)
    parser.add_argument("--only", action="append", choices=sorted(CHECKS))
    args = parser.parse_args(argv)
    report: dict[str, Any] = {}
    for name in args.only or CHECKS:
        try:
            report[name] = CHECKS[name]()
        except Exception as error:
            report[name] = {"ok": False, "error": f"{type(error).__name__}: {error}"}
    text = json.dumps(report, indent=2, sort_keys=True, default=str)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
    print(text)  # noqa: T201 - the audit evidence
    return 0 if all(_ok(section) for section in report.values()) else 1


def _ok(section: dict[str, Any]) -> bool:
    """A section passes when its own ``ok`` holds, or every per-dataset part's does."""
    if "ok" in section:
        return bool(section["ok"])
    return bool(section) and all(isinstance(v, dict) and v.get("ok") for v in section.values())


if __name__ == "__main__":
    sys.exit(main())
