"""Validation and locked-test runs per dataset (plan §3-§5).

``validate`` trains on the permitted partitions, scores validation, derives every
operating point from validation alone, saves the artifacts and writes the freeze
manifest. ``test`` refuses to run without a freeze manifest, records the read in the
ledger, verifies every artifact checksum, scores the locked test once and writes the
report. Neither stage reads data the plan does not allow it to read.
"""

import hashlib
import io
import json
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from uuid import NAMESPACE_URL, uuid5

import numpy as np
import skops.io as sio
from numpy.typing import NDArray
from sklearn.ensemble import IsolationForest

from ml.datasets.benchmarks import cicids2017
from ml.datasets.benchmarks import lab as lab_data
from ml.datasets.benchmarks.common import TabularDataset, concatenate, row_digests
from ml.datasets.benchmarks.prepare import (
    TEST_DAYS,
    VALIDATION_DAYS,
    clean_days,
    prepare_lab,
    prepare_nsl_kdd,
    public_root,
    without_features,
)
from ml.datasets.benchmarks.splits import SEED, group_ids, grouped_sample, ids_sha256
from ml.evaluation.detection import lab as lab_eval
from ml.evaluation.detection.freeze import (
    LEDGER_NAME,
    FreezeManifest,
    FrozenDetector,
    LockedTestError,
    Threshold,
    begin_read,
    complete_read,
    git_state,
    read_manifest,
    runtime,
    sha256_bytes,
    write_manifest,
)
from ml.evaluation.detection.metrics import DetectorReport, detector_report, max_f1_threshold
from ml.evaluation.detection.native import (
    AE_PARAMETERS,
    DenseNetwork,
    NativeAutoencoder,
    NativeForest,
    NativePreprocessing,
    fuse_scores,
    selection_and_calibration,
)
from packages.autoencoder.artifacts import deserialize_model as load_autoencoder
from packages.autoencoder.artifacts import serialize_model as dump_autoencoder
from packages.autoencoder.weights import dump_weights, load_weights
from packages.calibration import CalibrationTargets, LabelledScore, calibrate
from packages.detection.artifacts import deserialize_model as load_forest
from packages.detection.artifacts import serialize_model as dump_forest
from packages.fusion.policy import FusionPolicy
from packages.statistical.baseline import StatisticalDetector

PLAN: Final = "docs/PHASE_7_EVALUATION_PLAN.md (frozen 2026-10-05)"
REPOSITORY: Final = Path(__file__).resolve().parents[3]
_TRUSTED_SKOPS: Final = ["sklearn.tree._tree.Tree"]
OP_A, OP_B = "OP-A as-configured", "OP-B validation-max-F1"


@dataclass(frozen=True, slots=True)
class Paths:
    """Where reports, cached artifacts and dataset manifests live."""

    out: Path
    cache: Path
    datasets: Path

    def report(self, dataset: str, name: str) -> Path:
        """A report file of ``dataset``."""
        return self.out / dataset / name

    def artifact(self, dataset: str, name: str) -> Path:
        """A cached artifact of ``dataset``."""
        return self.cache / dataset / name

    @property
    def ledger(self) -> Path:
        """The locked-test ledger."""
        return self.out.parent / LEDGER_NAME


def _json(document: object) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True, default=str) + "\n").encode()


def _committed(paths: Paths, dataset: str) -> tuple[dict[str, Any], dict[str, Any], str]:
    manifest_bytes = (paths.datasets / dataset / "manifest.json").read_bytes()
    split = json.loads((paths.datasets / dataset / "splits.json").read_text(encoding="utf-8"))
    return json.loads(manifest_bytes), split, sha256_bytes(manifest_bytes)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise LockedTestError(message)


def _thresholds(points: Mapping[str, Threshold]) -> dict[str, tuple[float | None, bool]]:
    return {name: (value.threshold, value.strict) for name, value in points.items()}


def _store(paths: Paths, dataset: str, artifacts: Mapping[str, bytes]) -> dict[str, str]:
    directory = paths.cache / dataset
    directory.mkdir(parents=True, exist_ok=True)
    hashes: dict[str, str] = {}
    for name, data in artifacts.items():
        (directory / name).write_bytes(data)
        hashes[name] = sha256_bytes(data)
    return hashes


def _load(paths: Paths, dataset: str, expected: Mapping[str, str]) -> dict[str, bytes]:
    loaded: dict[str, bytes] = {}
    for name, digest in expected.items():
        data = paths.artifact(dataset, name).read_bytes()
        _require(sha256_bytes(data) == digest, f"artifact {name} does not match its freeze")
        loaded[name] = data
    return loaded


def tier_calibration(
    scores: NDArray[np.float64], truth: NDArray[np.int8], ids: Sequence[str], policy: FusionPolicy
) -> dict[str, Threshold]:
    """OP-C: ``cp-fpr-v1`` response-tier thresholds from validation fused scores."""
    samples = [
        LabelledScore(
            event_id=uuid5(NAMESPACE_URL, identifier),
            score=float(min(1.0, max(0.0, score))),
            label="malicious" if label == 1 else "benign",
        )
        for identifier, score, label in zip(ids, scores, truth, strict=True)
    ]
    result = calibrate(
        samples,
        CalibrationTargets(),
        fusion_version=policy.version,
        model_versions={},
        environment="lab",
        label_sources=[("dataset", "phase7-validation")],
    )
    return {
        f"OP-C {tier}": Threshold(threshold=tier_result.threshold, strict=False)
        for tier, tier_result in result.tiers.items()
    }


def _operating_points(
    scores: Mapping[str, NDArray[np.float64]],
    truth: NDArray[np.int8],
    defaults: Mapping[str, Threshold],
) -> dict[str, dict[str, Threshold]]:
    points: dict[str, dict[str, Threshold]] = {}
    for name, values in scores.items():
        scored = ~np.isnan(values)
        points[name] = {
            OP_A: defaults[name],
            OP_B: Threshold(
                threshold=max_f1_threshold(values[scored], truth[scored]), strict=False
            ),
        }
    return points


def _reports(
    scores: Mapping[str, NDArray[np.float64]],
    truth: NDArray[np.int8],
    family: NDArray[np.str_],
    points: Mapping[str, Mapping[str, Threshold]],
    *,
    intervals: bool,
    blocks: NDArray[np.int64] | None = None,
) -> dict[str, DetectorReport]:
    return {
        name: detector_report(
            name,
            values,
            truth,
            family,
            _thresholds(points[name]),
            intervals=intervals,
            blocks=blocks,
        )
        for name, values in scores.items()
    }


def _save_scores(path: Path, **arrays: NDArray[Any]) -> str:
    buffer = io.BytesIO()
    np.savez_compressed(buffer, **arrays)  # type: ignore[arg-type]
    data = buffer.getvalue()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return sha256_bytes(data)


def _freeze(
    paths: Paths,
    dataset: str,
    *,
    manifest_sha256: str,
    split_sha256: str,
    detectors: Mapping[str, FrozenDetector],
    fusion: Mapping[str, str | float | None],
    validation: Mapping[str, Any],
) -> str:
    report = _json(validation)
    target = paths.report(dataset, "validation.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(report)
    commit, dirty = git_state(REPOSITORY)
    return write_manifest(
        paths.report(dataset, "freeze.json"),
        FreezeManifest(
            plan=PLAN,
            dataset_id=dataset,
            dataset_manifest_sha256=manifest_sha256,
            split_sha256=split_sha256,
            git_commit=commit,
            git_dirty=dirty,
            runtime=runtime(),
            detectors=dict(detectors),
            fusion=dict(fusion),
            validation_report_sha256=sha256_bytes(report),
            created_at=datetime.now(UTC).isoformat(),
        ),
    )


def _frozen(paths: Paths, dataset: str) -> tuple[FreezeManifest, str]:
    """The freeze manifest and its hash (reading it touches no test data)."""
    freeze_path = paths.report(dataset, "freeze.json")
    _require(freeze_path.is_file(), "no freeze manifest: run validate first")
    return read_manifest(freeze_path)


def _begin(paths: Paths, dataset: str, digest: str, force: bool) -> str:
    """Record the locked-test read; called immediately before test data is touched."""
    return begin_read(paths.ledger, dataset, digest, force=force)


# ---------------------------------------------------------------------- native models


def _native_artifacts(
    preprocessing: NativePreprocessing, forest: NativeForest, autoencoder: NativeAutoencoder
) -> dict[str, bytes]:
    return {
        "preprocessing.json": preprocessing.model_dump_json().encode(),
        "forest.skops": sio.dumps(forest.estimator),
        "forest.json": json.dumps({"threshold": forest.threshold}).encode(),
        "autoencoder.pt": dump_weights(autoencoder.network.state_dict()),
        "autoencoder.json": json.dumps(
            {
                "width": autoencoder.width,
                "threshold": autoencoder.threshold,
                "summary": autoencoder.summary.model_dump(),
            }
        ).encode(),
    }


def _native_models(
    artifacts: Mapping[str, bytes],
) -> tuple[NativePreprocessing, NativeForest, NativeAutoencoder]:
    preprocessing = NativePreprocessing.model_validate_json(artifacts["preprocessing.json"])
    data = artifacts["forest.skops"]
    with zipfile.ZipFile(io.BytesIO(data)):
        pass
    _require(
        not set(sio.get_untrusted_types(data=data)) - set(_TRUSTED_SKOPS),
        "forest artifact holds untrusted types",
    )
    estimator = sio.loads(data, trusted=_TRUSTED_SKOPS)
    _require(type(estimator) is IsolationForest, "forest artifact is not an Isolation Forest")
    forest = NativeForest(estimator, float(json.loads(artifacts["forest.json"])["threshold"]))
    described = json.loads(artifacts["autoencoder.json"])
    network = DenseNetwork(int(described["width"]), AE_PARAMETERS)
    network.load_state_dict(load_weights(artifacts["autoencoder.pt"], network.state_dict()))
    network.eval()
    from ml.evaluation.detection.native import AutoencoderSummary

    autoencoder = NativeAutoencoder(
        network,
        int(described["width"]),
        float(described["threshold"]),
        AutoencoderSummary.model_validate(described["summary"]),
    )
    return preprocessing, forest, autoencoder


def _native_scores(
    preprocessing: NativePreprocessing,
    forest: NativeForest,
    autoencoder: NativeAutoencoder,
    policy: FusionPolicy,
    data: TabularDataset,
) -> dict[str, NDArray[np.float64]]:
    forest_scores = forest.scores(preprocessing.forest_matrix(data))
    ae_scores = autoencoder.scores(preprocessing.autoencoder_matrix(data))
    return {
        "isolation_forest": forest_scores,
        "autoencoder": ae_scores,
        "fusion": fuse_scores(policy, forest_scores, ae_scores, None),
    }


def _native_defaults(forest: NativeForest) -> dict[str, Threshold]:
    return {
        "isolation_forest": Threshold(threshold=forest.threshold, strict=True),
        "autoencoder": Threshold(threshold=0.5, strict=True),
        "fusion": Threshold(threshold=0.5, strict=False),
    }


def _native_freeze(
    paths: Paths,
    dataset: str,
    *,
    manifest_sha256: str,
    split_sha256: str,
    artifacts: Mapping[str, str],
    points: Mapping[str, Mapping[str, Threshold]],
    policy: FusionPolicy,
    validation: Mapping[str, Any],
) -> str:
    forest_files = {k: v for k, v in artifacts.items() if k.startswith(("forest", "preprocessing"))}
    ae_files = {
        k: v for k, v in artifacts.items() if k.startswith(("autoencoder", "preprocessing"))
    }
    return _freeze(
        paths,
        dataset,
        manifest_sha256=manifest_sha256,
        split_sha256=split_sha256,
        detectors={
            "isolation_forest": FrozenDetector(
                identity="dataset-native IsolationForest, ADIS ForestParameters()",
                artifacts=forest_files,
                thresholds=dict(points["isolation_forest"]),
            ),
            "autoencoder": FrozenDetector(
                identity="dataset-native ADIS-architecture autoencoder (batch 256)",
                artifacts=ae_files,
                thresholds=dict(points["autoencoder"]),
            ),
            "fusion": FrozenDetector(
                identity=f"ADIS fusion {policy.version}; statistical abstains (no host history)",
                artifacts={},
                thresholds=dict(points["fusion"]),
            ),
        },
        fusion={
            "version": policy.version,
            "secondary_subset": "TEST rows without an exact feature twin in the fit partition",
        },
        validation=validation,
    )


def _native_report(
    scores: Mapping[str, NDArray[np.float64]],
    truth: NDArray[np.int8],
    family: NDArray[np.str_],
    points: Mapping[str, Mapping[str, Threshold]],
    *,
    intervals: bool,
) -> dict[str, Any]:
    return {
        name: report.model_dump(mode="json")
        for name, report in _reports(scores, truth, family, points, intervals=intervals).items()
    }


# -------------------------------------------------------------------------- NSL-KDD


def validate_nsl_kdd(paths: Paths, policy: FusionPolicy) -> str:
    """Train on FIT, calibrate the autoencoder on VAL normal rows, freeze (plan §3.2)."""
    committed, split_doc, manifest_sha = _committed(paths, "nsl_kdd")
    prepared, train, _test, split = prepare_nsl_kdd(public_root())
    _require(
        prepared.manifest.normalized_sha256 == committed["normalized_sha256"]
        and split.manifest.split_sha256 == split_doc["split_sha256"],
        "NSL-KDD differs from its Step 7.1 manifest",
    )
    fit = train.take(split.indices["FIT"])
    validation = train.take(split.indices["VAL"])
    preprocessing = NativePreprocessing.fit(fit)
    forest = NativeForest.fit(preprocessing.forest_matrix(fit))
    selection, calibration = selection_and_calibration(np.flatnonzero(validation.binary == 0))
    autoencoder = NativeAutoencoder.fit(
        preprocessing.autoencoder_matrix(fit),
        preprocessing.autoencoder_matrix(validation.take(selection)),
        preprocessing.autoencoder_matrix(validation.take(calibration)),
    )
    scores = _native_scores(preprocessing, forest, autoencoder, policy, validation)
    points = _operating_points(scores, validation.binary, _native_defaults(forest))
    ids = [str(value) for value in validation.row_ids().tolist()]
    points["fusion"].update(tier_calibration(scores["fusion"], validation.binary, ids, policy))
    artifacts = _store(paths, "nsl_kdd", _native_artifacts(preprocessing, forest, autoencoder))
    scores_sha = _save_scores(
        paths.artifact("nsl_kdd", "validation_scores.npz"),
        truth=validation.binary,
        family=validation.family,
        row_ids=validation.row_ids(),
        **scores,
    )
    report = {
        "stage": "validation",
        "partition": "VAL",
        "scores_sha256": scores_sha,
        "detectors": _native_report(
            scores, validation.binary, validation.family, points, intervals=False
        ),
        "statistical": "NOT APPLICABLE: NSL-KDD has no host or time to build a baseline",
        "autoencoder_training": autoencoder.summary.model_dump(),
        "forest_threshold": forest.threshold,
    }
    return _native_freeze(
        paths,
        "nsl_kdd",
        manifest_sha256=manifest_sha,
        split_sha256=split.manifest.split_sha256,
        artifacts=artifacts,
        points=points,
        policy=policy,
        validation=report,
    )


def locked_test_nsl_kdd(
    paths: Paths, policy: FusionPolicy, *, force: bool = False
) -> dict[str, Any]:
    """Score KDDTest+ once with the frozen candidate."""
    manifest, digest = _frozen(paths, "nsl_kdd")
    artifacts = {k: v for d in manifest.detectors.values() for k, v in d.artifacts.items()}
    preprocessing, forest, autoencoder = _native_models(_load(paths, "nsl_kdd", artifacts))
    root = public_root()
    status = _begin(paths, "nsl_kdd", digest, force)
    _, train, test, split = prepare_nsl_kdd(root)
    _require(split.manifest.split_sha256 == manifest.split_sha256, "split changed since freeze")
    scores = _native_scores(preprocessing, forest, autoencoder, policy, test)
    points = {name: detector.thresholds for name, detector in manifest.detectors.items()}
    fit_digests = row_digests(train.take(split.indices["FIT"]))
    novel = ~np.isin(row_digests(test), fit_digests)
    return _finish_native(paths, "nsl_kdd", manifest, digest, status, scores, test, points, novel)


def _finish_native(
    paths: Paths,
    dataset: str,
    manifest: FreezeManifest,
    digest: str,
    status: str,
    scores: Mapping[str, NDArray[np.float64]],
    test: TabularDataset,
    points: Mapping[str, Mapping[str, Threshold]],
    novel: NDArray[np.bool_],
) -> dict[str, Any]:
    scores_sha = _save_scores(
        paths.artifact(dataset, "test_scores.npz"),
        truth=test.binary,
        family=test.family,
        row_ids=test.row_ids(),
        novel=novel,
        **scores,
    )
    report = {
        "stage": "locked-test",
        "partition": "TEST",
        "freeze_sha256": digest,
        "ledger_status": status,
        "independent": status == "first",
        "scores_sha256": scores_sha,
        "detectors": _native_report(scores, test.binary, test.family, points, intervals=True),
        "secondary_without_fit_twin": {
            "rows": int(novel.sum()),
            "detectors": _native_report(
                {name: values[novel] for name, values in scores.items()},
                test.binary[novel],
                test.family[novel],
                points,
                intervals=False,
            ),
        },
        "statistical": "NOT APPLICABLE: no host or time in this dataset",
    }
    paths.report(dataset, "test.json").write_bytes(_json(report))
    complete_read(paths.ledger, dataset, digest, note=f"scores {scores_sha[:16]}")
    return report


# ---------------------------------------------------------------------- CICIDS-2017


def _monday(root: Path) -> tuple[TabularDataset, NDArray[np.bool_]]:
    day = clean_days(root, ("monday",))
    calibration = grouped_sample(
        group_ids(day.digests), np.zeros(len(day.dataset), dtype=np.int64), 0.1, SEED
    )
    return day.dataset, calibration


def _days(
    root: Path,
    days: Sequence[str],
    score: Callable[[TabularDataset], dict[str, NDArray[np.float64]]],
    fit_digests: NDArray[np.bytes_] | None = None,
) -> tuple[dict[str, NDArray[np.float64]], TabularDataset, NDArray[np.bool_]]:
    """Score each file of ``days`` separately (memory bounded by one file).

    Only scores, labels and row ids are kept; rows come in capture order, the order of the
    Step 7.1 split manifest.
    """
    collected: dict[str, list[NDArray[np.float64]]] = {}
    light: list[TabularDataset] = []
    novel: list[NDArray[np.bool_]] = []
    base = root / cicids2017.SUBDIRECTORY
    for index, (day, name) in enumerate(cicids2017.FILES):
        if day not in days:
            continue
        cleaned = cicids2017.clean(cicids2017.parse_file(base / name, source_index=index)).dataset
        for detector, values in score(cleaned).items():
            collected.setdefault(detector, []).append(values)
        if fit_digests is not None:
            novel.append(~np.isin(row_digests(cleaned), fit_digests))
        light.append(without_features(cleaned))
        del cleaned
    joined = concatenate(light)
    return (
        {name: np.concatenate(values) for name, values in collected.items()},
        joined,
        np.concatenate(novel) if novel else np.zeros(len(joined), dtype=np.bool_),
    )


def validate_cicids2017(paths: Paths, policy: FusionPolicy) -> str:
    """Fit on Monday FIT, calibrate on CAL, score Tuesday-Wednesday, freeze (plan §3.3)."""
    _, split_doc, manifest_sha = _committed(paths, "cicids2017")
    root = public_root()
    monday, calibration_mask = _monday(root)
    partitions = split_doc["partitions"]
    _require(
        ids_sha256(monday.take(~calibration_mask).row_ids()) == partitions["FIT"]["row_ids_sha256"]
        and ids_sha256(monday.take(calibration_mask).row_ids())
        == partitions["CAL"]["row_ids_sha256"],
        "Monday FIT/CAL differ from the Step 7.1 split",
    )
    fit = monday.take(~calibration_mask)
    calibration_rows = monday.take(calibration_mask)
    preprocessing = NativePreprocessing.fit(fit)
    forest = NativeForest.fit(preprocessing.forest_matrix(fit))
    selection, calibration = selection_and_calibration(
        np.arange(len(calibration_rows), dtype=np.int64)
    )
    autoencoder = NativeAutoencoder.fit(
        preprocessing.autoencoder_matrix(fit),
        preprocessing.autoencoder_matrix(calibration_rows.take(selection)),
        preprocessing.autoencoder_matrix(calibration_rows.take(calibration)),
    )
    del monday, fit, calibration_rows

    def score(data: TabularDataset) -> dict[str, NDArray[np.float64]]:
        return _native_scores(preprocessing, forest, autoencoder, policy, data)

    scores, validation, _ = _days(root, VALIDATION_DAYS, score)
    _require(
        ids_sha256(validation.row_ids()) == partitions["VAL"]["row_ids_sha256"],
        "VAL rows differ from the Step 7.1 split",
    )
    points = _operating_points(scores, validation.binary, _native_defaults(forest))
    ids = [str(value) for value in validation.row_ids().tolist()]
    points["fusion"].update(tier_calibration(scores["fusion"], validation.binary, ids, policy))
    artifacts = _store(paths, "cicids2017", _native_artifacts(preprocessing, forest, autoencoder))
    scores_sha = _save_scores(
        paths.artifact("cicids2017", "validation_scores.npz"),
        truth=validation.binary,
        family=validation.family,
        row_ids=validation.row_ids(),
        **scores,
    )
    report = {
        "stage": "validation",
        "partition": "VAL (Tuesday, Wednesday)",
        "scores_sha256": scores_sha,
        "detectors": _native_report(
            scores, validation.binary, validation.family, points, intervals=False
        ),
        "statistical": "NOT APPLICABLE: CICIDS-2017 (MachineLearningCVE) has no host or time",
        "autoencoder_training": autoencoder.summary.model_dump(),
        "forest_threshold": forest.threshold,
    }
    return _native_freeze(
        paths,
        "cicids2017",
        manifest_sha256=manifest_sha,
        split_sha256=split_doc["split_sha256"],
        artifacts=artifacts,
        points=points,
        policy=policy,
        validation=report,
    )


def locked_test_cicids2017(
    paths: Paths, policy: FusionPolicy, *, force: bool = False
) -> dict[str, Any]:
    """Score Thursday-Friday once with the frozen candidate."""
    manifest, digest = _frozen(paths, "cicids2017")
    _, split_doc, _ = _committed(paths, "cicids2017")
    _require(split_doc["split_sha256"] == manifest.split_sha256, "split changed since freeze")
    root = public_root()
    artifacts = {k: v for d in manifest.detectors.values() for k, v in d.artifacts.items()}
    preprocessing, forest, autoencoder = _native_models(_load(paths, "cicids2017", artifacts))
    monday, calibration_mask = _monday(root)
    fit_digests = row_digests(monday.take(~calibration_mask))
    del monday
    status = _begin(paths, "cicids2017", digest, force)

    def score(data: TabularDataset) -> dict[str, NDArray[np.float64]]:
        return _native_scores(preprocessing, forest, autoencoder, policy, data)

    scores, test, novel = _days(root, TEST_DAYS, score, fit_digests)
    _require(
        ids_sha256(test.row_ids()) == split_doc["partitions"]["TEST"]["row_ids_sha256"],
        "TEST rows differ from the Step 7.1 split",
    )
    points = {name: detector.thresholds for name, detector in manifest.detectors.items()}
    return _finish_native(
        paths, "cicids2017", manifest, digest, status, scores, test, points, novel
    )


# ---------------------------------------------------------------------- ADIS-LAB-v1


def _lab_prepared(paths: Paths) -> tuple[lab_data.LabDataset, lab_data.LabPartitions, str, str]:
    committed, split_doc, manifest_sha = _committed(paths, "adis_lab_v1")
    prepared, dataset, parts = prepare_lab()
    _require(
        prepared.manifest.normalized_sha256 == committed["normalized_sha256"]
        and prepared.manifest.details["vectors_sha256"] == committed["details"]["vectors_sha256"]
        and prepared.split.split_sha256 == split_doc["split_sha256"],
        "ADIS-LAB-v1 differs from its Step 7.1 manifest",
    )
    return dataset, parts, manifest_sha, split_doc["split_sha256"]


def _lab_scores(scored: lab_eval.LabScores) -> dict[str, NDArray[np.float64]]:
    return {
        "isolation_forest": scored.isolation_forest,
        "autoencoder": scored.autoencoder,
        "statistical": scored.statistical,
        "fusion": scored.fusion,
    }


def validate_lab(paths: Paths, policy: FusionPolicy) -> str:
    """Train the real ADIS models, score VAL with every detector and fusion, freeze."""
    dataset, parts, manifest_sha, split_sha = _lab_prepared(paths)
    models = lab_eval.train_models(dataset, parts)
    _require(
        models.forest.model.metadata.provenance.training_sha256
        == lab_data.vectors_sha256(parts.parts["TRAIN"]),
        "the forest was not trained on exactly TRAIN",
    )
    history = lab_eval.HostHistory(dataset.vectors)
    statistics = lab_eval.default_statistics()
    rows = parts.parts["VAL"]
    scored = lab_eval.score_partition(
        rows,
        models.forest.model,
        models.autoencoder.model,
        history,
        policy=policy,
        statistics=statistics,
    )
    scores = _lab_scores(scored)
    truth, family = lab_eval.truth(dataset, rows)
    defaults = {
        "isolation_forest": Threshold(
            threshold=models.forest.model.metadata.anomaly_threshold, strict=True
        ),
        "autoencoder": Threshold(threshold=0.5, strict=True),
        "statistical": Threshold(threshold=0.0, strict=True),
        "fusion": Threshold(threshold=0.5, strict=False),
    }
    points = _operating_points(scores, truth, defaults)
    points["fusion"].update(
        tier_calibration(scores["fusion"], truth, [str(r.id) for r in rows], policy)
    )
    forest_bytes = dump_forest(models.forest.model)
    ae_bytes = dump_autoencoder(models.autoencoder.model)
    artifacts = _store(
        paths, "adis_lab_v1", {"forest.adis": forest_bytes, "autoencoder.adis": ae_bytes}
    )
    reports = _reports(scores, truth, family, points, intervals=False)
    scores_sha = _save_scores(
        paths.artifact("adis_lab_v1", "validation_scores.npz"),
        truth=truth,
        family=family,
        vector_ids=np.asarray([str(row.id) for row in rows]),
        **scores,
    )
    report = {
        "stage": "validation",
        "partition": "VAL",
        "scores_sha256": scores_sha,
        "detectors": {name: value.model_dump(mode="json") for name, value in reports.items()},
        "incidents": {
            name: {
                op: lab_eval.incidents(dataset, rows, scores[name], t.threshold, strict=t.strict)
                for op, t in points[name].items()
            }
            for name in scores
        },
        "forest_training": {
            "validation": models.forest.validation.model_dump(mode="json"),
            "adis_internal_test_is_VAL": models.forest.test.model_dump(mode="json"),
            "provenance": models.forest.model.metadata.provenance.model_dump(mode="json"),
        },
        "autoencoder_training": models.autoencoder.model.metadata.training.model_dump(mode="json"),
        "autoencoder_calibration": models.autoencoder.model.metadata.calibration.model_dump(
            mode="json"
        ),
    }
    stat_policy = StatisticalDetector(statistics).policy_fingerprint
    return _freeze(
        paths,
        "adis_lab_v1",
        manifest_sha256=manifest_sha,
        split_sha256=split_sha,
        detectors={
            "isolation_forest": FrozenDetector(
                identity=f"ADIS IsolationForestModel {lab_eval.IF_VERSION}",
                artifacts={"forest.adis": artifacts["forest.adis"]},
                thresholds=points["isolation_forest"],
            ),
            "autoencoder": FrozenDetector(
                identity=f"ADIS AutoencoderModel {lab_eval.AE_VERSION}",
                artifacts={"autoencoder.adis": artifacts["autoencoder.adis"]},
                thresholds=points["autoencoder"],
            ),
            "statistical": FrozenDetector(
                identity=f"ADIS StatisticalDetector host-zscore-v1 policy {stat_policy}",
                artifacts={},
                thresholds=points["statistical"],
            ),
            "fusion": FrozenDetector(
                identity=f"ADIS fuse {policy.version}",
                artifacts={},
                thresholds=points["fusion"],
            ),
        },
        fusion={"version": policy.version, "statistical_policy": stat_policy},
        validation=report,
    )


def locked_test_lab(paths: Paths, policy: FusionPolicy, *, force: bool = False) -> dict[str, Any]:
    """Score the lab's locked test once with the frozen candidate."""
    manifest, digest = _frozen(paths, "adis_lab_v1")
    artifacts = _load(
        paths,
        "adis_lab_v1",
        {
            **manifest.detectors["isolation_forest"].artifacts,
            **manifest.detectors["autoencoder"].artifacts,
        },
    )
    forest = load_forest(artifacts["forest.adis"], expected_version=lab_eval.IF_VERSION)
    autoencoder = load_autoencoder(
        artifacts["autoencoder.adis"], expected_version=lab_eval.AE_VERSION
    )
    statistics = lab_eval.default_statistics()
    stat_policy = StatisticalDetector(statistics).policy_fingerprint
    _require(manifest.fusion["statistical_policy"] == stat_policy, "statistical policy changed")
    _require(manifest.fusion["version"] == policy.version, "fusion policy changed")
    status = _begin(paths, "adis_lab_v1", digest, force)
    dataset, parts, _, split_sha = _lab_prepared(paths)
    _require(split_sha == manifest.split_sha256, "split changed since freeze")
    rows = parts.parts["TEST"]
    scored = lab_eval.score_partition(
        rows,
        forest,
        autoencoder,
        lab_eval.HostHistory(dataset.vectors),
        policy=policy,
        statistics=statistics,
    )
    scores = _lab_scores(scored)
    truth, family = lab_eval.truth(dataset, rows)
    points = {name: detector.thresholds for name, detector in manifest.detectors.items()}
    block_ids = lab_eval.blocks(rows)
    scores_sha = _save_scores(
        paths.artifact("adis_lab_v1", "test_scores.npz"),
        truth=truth,
        family=family,
        blocks=block_ids,
        vector_ids=np.asarray([str(value) for value in scored.vector_ids]),
        **scores,
    )
    reports = _reports(scores, truth, family, points, intervals=True, blocks=block_ids)
    fusion_b = points["fusion"][OP_B].threshold
    report = {
        "stage": "locked-test",
        "partition": "TEST",
        "freeze_sha256": digest,
        "ledger_status": status,
        "independent": status == "first",
        "scores_sha256": scores_sha,
        "detectors": {name: value.model_dump(mode="json") for name, value in reports.items()},
        "incidents": {
            name: {
                op: lab_eval.incidents(dataset, rows, scores[name], t.threshold, strict=t.strict)
                for op, t in points[name].items()
            }
            for name in scores
        },
        "examples_at_fusion_op_b": lab_eval.examples(dataset, rows, scores["fusion"], fusion_b),
    }
    paths.report("adis_lab_v1", "test.json").write_bytes(_json(report))
    complete_read(paths.ledger, "adis_lab_v1", digest, note=f"scores {scores_sha[:16]}")
    return report


def checksum(path: Path) -> str:
    """SHA-256 of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def recompute(paths: Paths, dataset: str, stage: str) -> dict[str, bool]:
    """Recompute a report's detector measures from its saved scores and the freeze.

    Returns, per detector, whether the recomputed measures equal the stored report. Reads
    only artifacts written by an earlier run (score arrays, freeze, report); never data.
    """
    manifest, _ = _frozen(paths, dataset)
    points = {name: detector.thresholds for name, detector in manifest.detectors.items()}
    name = "validation" if stage == "validate" else "test"
    arrays = np.load(paths.artifact(dataset, f"{name}_scores.npz"), allow_pickle=False)
    stored = json.loads(paths.report(dataset, f"{name}.json").read_text(encoding="utf-8"))
    scores = {detector: arrays[detector] for detector in points if detector in arrays.files}
    truth, family = arrays["truth"].astype(np.int8), arrays["family"]
    blocks = arrays["blocks"] if "blocks" in arrays.files else None
    reports = _reports(scores, truth, family, points, intervals=name == "test", blocks=blocks)

    def canonical(document: dict[str, Any]) -> dict[str, Any]:
        # The freeze stores operating points sorted by name; a report keeps their order.
        points_by_name = {point["operating_point"]: point for point in document["points"]}
        return {**document, "points": points_by_name}

    return {
        detector: canonical(json.loads(json.dumps(report.model_dump(mode="json"))))
        == canonical(stored["detectors"][detector])
        for detector, report in reports.items()
    }
