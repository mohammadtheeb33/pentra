"""Phase 7 remediation runs (docs/PHASE_7_REMEDIATION_PLAN.md): validate, freeze, read once.

- ``validate-lab``: the ADIS detectors on ADIS-LAB-v2 (feature set 2.0). Isolation Forest
  and Autoencoder (early stopping, at most 300 epochs, patience 20) train on TRAIN/CAL;
  VAL alone chooses the fusion weights (grid in tenths, highest PR-AUC), OP-B (max-F1)
  and OP-C (``cp-fpr-v2``, host-hour units). Writes ``validation.json`` and the freeze.
- ``test-lab``: reads ADIS-LAB-v2 TEST once with the frozen candidate.
- ``validate-native``: dataset-native candidates on CICIDS-2017 (Step 7.1 FIT/CAL/VAL
  only): forest on raw or signed-log features, the autoencoder, K-Means distance
  (k = 8, 16, 32); VAL chooses the combination and the fusion weights. Freezes.
- ``test-external``: reads the nine CSE-CIC-IDS2018 files once with the frozen candidate.

Outputs under ``ml/experiments/phase7r`` (artifacts and score arrays in ``cache/``, not
committed), with their own locked-test ledger. ``python -m
ml.evaluation.detection.remediation STAGE``.
"""

import argparse
import io
import itertools
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final
from uuid import NAMESPACE_URL, uuid5

import numpy as np
import skops.io as sio
from numpy.typing import NDArray
from sklearn.cluster import KMeans

from ml.datasets.benchmarks import cse_cic_ids2018
from ml.datasets.benchmarks import lab as lab_data
from ml.datasets.benchmarks.common import TabularDataset, concatenate
from ml.datasets.benchmarks.prepare import VALIDATION_DAYS, prepare_lab_v2, public_root
from ml.datasets.benchmarks.splits import SEED, ids_sha256
from ml.evaluation.calibration import independence_unit
from ml.evaluation.detection import lab as lab_eval
from ml.evaluation.detection import runner
from ml.evaluation.detection.freeze import (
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
from ml.evaluation.detection.holdout import measure_at
from ml.evaluation.detection.metrics import max_f1_threshold, pr_auc, ranked, roc_auc
from ml.evaluation.detection.native import (
    AE_PARAMETERS,
    NativeAutoencoder,
    NativeForest,
    NativePreprocessing,
    fuse_scores,
    selection_and_calibration,
)
from packages.autoencoder.artifacts import deserialize_model as load_autoencoder
from packages.autoencoder.artifacts import serialize_model as dump_autoencoder
from packages.autoencoder.metadata import AEParameters
from packages.calibration import CalibrationTargets, LabelledScore, calibrate
from packages.config import FusionSettings
from packages.detection.artifacts import deserialize_model as load_forest
from packages.detection.artifacts import serialize_model as dump_forest
from packages.fusion.policy import FusionPolicy
from packages.statistical.baseline import StatisticalDetector

PLAN: Final = "docs/PHASE_7_REMEDIATION_PLAN.md (pre-registered 2026-10-12)"
ROOT: Final = Path("ml/experiments/phase7r")
PHASE7: Final = Path("ml/experiments/phase7")
LAB: Final = "adis_lab_v2"
NATIVE: Final = "cicids2017_v2"
EXTERNAL: Final = "cse_cic_ids2018"
IF_V2: Final = "p7r-lab-if-v2"
AE_V2: Final = "p7r-lab-ae-v2"
AE_V2_PARAMETERS: Final = AEParameters(epochs=300, patience=20)
NATIVE_AE_PARAMETERS: Final = AE_PARAMETERS.model_copy(update={"epochs": 300, "patience": 20})
DEFAULT_WEIGHTS: Final = {"isolation_forest": 0.4, "autoencoder": 0.4, "statistical": 0.2}
KMEANS_SIZES: Final = (8, 16, 32)
FOREST_VARIANTS: Final = ("raw", "log1p")
OP_B: Final = runner.OP_B


def paths() -> runner.Paths:
    """Where the remediation's reports, cache and dataset manifests live."""
    return runner.Paths(out=ROOT / "detection", cache=ROOT / "cache", datasets=ROOT / "datasets")


def _json(document: object) -> bytes:
    return (json.dumps(document, indent=2, sort_keys=True, default=str) + "\n").encode()


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


# ------------------------------------------------------------- fusion weight search


def weight_grid(names: Sequence[str]) -> list[dict[str, float]]:
    """Every weighting of ``names`` in tenths, each at least 0.1, summing to 1."""
    return [
        {name: tenths / 10 for name, tenths in zip(names, combination, strict=True)}
        for combination in itertools.product(range(1, 10), repeat=len(names))
        if sum(combination) == 10
    ]


def select_weights(
    names: Sequence[str],
    truth: NDArray[np.int8],
    fused: Callable[[Mapping[str, float]], NDArray[np.float64]],
    default: Mapping[str, float],
) -> tuple[dict[str, float], float, list[dict[str, Any]]]:
    """The weights whose fused score has the highest PR-AUC (ties: closest to ``default``)."""
    table: list[dict[str, Any]] = []
    best: tuple[tuple[float, float], dict[str, float], float] | None = None
    for weights in weight_grid(names):
        scores = fused(weights)
        value = pr_auc(ranked(scores, truth))
        _require(value is not None, "PR-AUC needs both classes")
        assert value is not None  # noqa: S101 - checked just above
        distance = sum(abs(weights[name] - default.get(name, 0.0)) for name in names)
        table.append({"weights": weights, "pr_auc": value})
        key = (value, -distance)
        if best is None or key > best[0]:
            best = (key, weights, value)
    assert best is not None  # noqa: S101 - the grid is never empty
    return best[1], best[2], table


def policy_of(weights: Mapping[str, float]) -> FusionPolicy:
    """The fusion policy with ``weights`` and every other fusion default."""
    return FusionPolicy.from_settings(
        FusionSettings.model_validate(
            {
                "fusion_if_weight": weights["isolation_forest"],
                "fusion_ae_weight": weights["autoencoder"],
                "fusion_stat_weight": weights["statistical"],
            }
        )
    )


# ------------------------------------------------------------------- ADIS-LAB-v2


def _lab_prepared(
    where: runner.Paths,
) -> tuple[lab_data.LabDataset, lab_data.LabPartitions, str, str]:
    committed, split_doc, manifest_sha = runner._committed(where, LAB)
    prepared, dataset, parts = prepare_lab_v2()
    _require(
        prepared.manifest.normalized_sha256 == committed["normalized_sha256"]
        and prepared.manifest.details["vectors_sha256"] == committed["details"]["vectors_sha256"]
        and prepared.split.split_sha256 == split_doc["split_sha256"],
        "ADIS-LAB-v2 differs from its committed manifest",
    )
    return dataset, parts, manifest_sha, split_doc["split_sha256"]


def _units(rows: Sequence[Any]) -> NDArray[np.str_]:
    return np.asarray([independence_unit(row.host_id, row.window_end) for row in rows])


def _op_c(
    fused: NDArray[np.float64],
    truth: NDArray[np.int8],
    ids: Sequence[str],
    units: NDArray[np.str_],
    policy: FusionPolicy,
) -> dict[str, Threshold]:
    result = calibrate(
        [
            LabelledScore(
                event_id=uuid5(NAMESPACE_URL, identifier),
                score=float(min(1.0, max(0.0, score))),
                label="malicious" if label == 1 else "benign",
                unit=str(unit),
            )
            for identifier, score, label, unit in zip(ids, fused, truth, units, strict=True)
        ],
        CalibrationTargets(),
        fusion_version=policy.version,
        model_versions={},
        environment="lab",
        label_sources=[("dataset", "phase7r-validation")],
    )
    return {
        f"OP-C {tier}": Threshold(threshold=value.threshold, strict=False)
        for tier, value in result.tiers.items()
    }


def validate_lab(where: runner.Paths) -> str:
    """Train, select on VAL and freeze the ADIS candidate (plan §1.4)."""
    dataset, parts, manifest_sha, split_sha = _lab_prepared(where)
    models = lab_eval.train_models(
        dataset,
        parts,
        if_version=IF_V2,
        ae_version=AE_V2,
        ae_parameters=AE_V2_PARAMETERS,
        reason="ADIS-LAB-v2 ground truth selects benign rows (Phase 7 remediation)",
    )
    _require(
        models.forest.model.metadata.provenance.training_sha256
        == lab_data.vectors_sha256(parts.parts["TRAIN"]),
        "the forest was not trained on exactly TRAIN",
    )
    statistics = lab_eval.default_statistics()
    rows = parts.parts["VAL"]
    scored = lab_eval.score_partition(
        rows,
        models.forest.model,
        models.autoencoder.model,
        lab_eval.HostHistory(dataset.vectors),
        policy=lab_eval.default_policy(),
        statistics=statistics,
    )
    truth, family = lab_eval.truth(dataset, rows)
    detectors = ("isolation_forest", "autoencoder", "statistical")
    weights, best, table = select_weights(
        detectors,
        truth,
        lambda w: fuse_scores(
            policy_of(w), scored.isolation_forest, scored.autoencoder, scored.statistical
        ),
        DEFAULT_WEIGHTS,
    )
    policy = policy_of(weights)
    scores = {
        "isolation_forest": scored.isolation_forest,
        "autoencoder": scored.autoencoder,
        "statistical": scored.statistical,
        "fusion": fuse_scores(
            policy, scored.isolation_forest, scored.autoencoder, scored.statistical
        ),
    }
    defaults = {
        "isolation_forest": Threshold(
            threshold=models.forest.model.metadata.anomaly_threshold, strict=True
        ),
        "autoencoder": Threshold(threshold=0.5, strict=True),
        "statistical": Threshold(threshold=0.0, strict=True),
        "fusion": Threshold(threshold=0.5, strict=False),
    }
    points = runner._operating_points(scores, truth, defaults)
    ids = [str(row.id) for row in rows]
    units = _units(rows)
    points["fusion"].update(_op_c(scores["fusion"], truth, ids, units, policy))
    artifacts = runner._store(
        where,
        LAB,
        {
            "forest.adis": dump_forest(models.forest.model),
            "autoencoder.adis": dump_autoencoder(models.autoencoder.model),
        },
    )
    scores_sha = runner._save_scores(
        where.artifact(LAB, "validation_scores.npz"),
        truth=truth,
        family=family,
        units=units,
        vector_ids=np.asarray(ids),
        **scores,
    )
    reports = runner._reports(scores, truth, family, points, intervals=False)
    stat_policy = StatisticalDetector(statistics).policy_fingerprint
    report = {
        "stage": "validation",
        "partition": "VAL",
        "scores_sha256": scores_sha,
        "fusion_weights": weights,
        "fusion_weights_val_pr_auc": best,
        "fusion_weight_grid": table,
        "detectors": {name: value.model_dump(mode="json") for name, value in reports.items()},
        "incidents": {
            op: lab_eval.incidents(dataset, rows, scores["fusion"], t.threshold, strict=t.strict)
            for op, t in points["fusion"].items()
            if t.threshold is not None
        },
        "autoencoder_training": models.autoencoder.model.metadata.training.model_dump(mode="json"),
        "forest_training": models.forest.validation.model_dump(mode="json"),
    }
    return _freeze(
        where,
        LAB,
        manifest_sha256=manifest_sha,
        split_sha256=split_sha,
        detectors={
            "isolation_forest": FrozenDetector(
                identity=f"ADIS IsolationForestModel {IF_V2} (feature set 2.0)",
                artifacts={"forest.adis": artifacts["forest.adis"]},
                thresholds=points["isolation_forest"],
            ),
            "autoencoder": FrozenDetector(
                identity=f"ADIS AutoencoderModel {AE_V2} (feature set 2.0, early stopping)",
                artifacts={"autoencoder.adis": artifacts["autoencoder.adis"]},
                thresholds=points["autoencoder"],
            ),
            "statistical": FrozenDetector(
                identity=f"ADIS StatisticalDetector host-zscore-v1 policy {stat_policy}",
                artifacts={},
                thresholds=points["statistical"],
            ),
            "fusion": FrozenDetector(
                identity=f"ADIS fuse {policy.version}", artifacts={}, thresholds=points["fusion"]
            ),
        },
        fusion={
            "version": policy.version,
            "statistical_policy": stat_policy,
            "if_weight": weights["isolation_forest"],
            "ae_weight": weights["autoencoder"],
            "stat_weight": weights["statistical"],
        },
        validation=report,
    )


def _freeze(
    where: runner.Paths,
    dataset: str,
    *,
    manifest_sha256: str,
    split_sha256: str,
    detectors: Mapping[str, FrozenDetector],
    fusion: Mapping[str, str | float | None],
    validation: Mapping[str, Any],
) -> str:
    report = _json(validation)
    target = where.report(dataset, "validation.json")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(report)
    commit, dirty = git_state(runner.REPOSITORY)
    return write_manifest(
        where.report(dataset, "freeze.json"),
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


def frozen_lab_policy(manifest: FreezeManifest) -> FusionPolicy:
    """The fusion policy the lab candidate was frozen with (checked against its version)."""
    weights = {
        "isolation_forest": float(manifest.fusion["if_weight"] or 0),
        "autoencoder": float(manifest.fusion["ae_weight"] or 0),
        "statistical": float(manifest.fusion["stat_weight"] or 0),
    }
    policy = policy_of(weights)
    _require(policy.version == manifest.fusion["version"], "fusion policy changed since the freeze")
    return policy


def test_lab(where: runner.Paths) -> dict[str, Any]:
    """Read ADIS-LAB-v2 TEST once with the frozen candidate."""
    manifest, digest = read_manifest(where.report(LAB, "freeze.json"))
    artifacts = runner._load(
        where,
        LAB,
        {
            **manifest.detectors["isolation_forest"].artifacts,
            **manifest.detectors["autoencoder"].artifacts,
        },
    )
    forest = load_forest(artifacts["forest.adis"], expected_version=IF_V2)
    autoencoder = load_autoencoder(artifacts["autoencoder.adis"], expected_version=AE_V2)
    statistics = lab_eval.default_statistics()
    _require(
        manifest.fusion["statistical_policy"] == StatisticalDetector(statistics).policy_fingerprint,
        "statistical policy changed",
    )
    policy = frozen_lab_policy(manifest)
    status = begin_read(where.ledger, LAB, digest)
    dataset, parts, _, split_sha = _lab_prepared(where)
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
    scores = runner._lab_scores(scored)
    truth, family = lab_eval.truth(dataset, rows)
    points = {name: detector.thresholds for name, detector in manifest.detectors.items()}
    blocks = lab_eval.blocks(rows)
    units = _units(rows)
    scores_sha = runner._save_scores(
        where.artifact(LAB, "test_scores.npz"),
        truth=truth,
        family=family,
        blocks=blocks,
        units=units,
        vector_ids=np.asarray([str(value) for value in scored.vector_ids]),
        **scores,
    )
    reports = runner._reports(scores, truth, family, points, intervals=True, blocks=blocks)
    report = {
        "stage": "locked-test",
        "partition": "TEST",
        "freeze_sha256": digest,
        "ledger_status": status,
        "independent": status == "first",
        "scores_sha256": scores_sha,
        "detectors": {name: value.model_dump(mode="json") for name, value in reports.items()},
        "incidents": {
            op: lab_eval.incidents(dataset, rows, scores["fusion"], t.threshold, strict=t.strict)
            for op, t in points["fusion"].items()
            if t.threshold is not None
        },
        "op_c_units": {
            op: measure_at(t.threshold, scores["fusion"], truth, units, 0.95)
            for op, t in points["fusion"].items()
            if op.startswith("OP-C")
        },
        "examples_at_fusion_op_b": lab_eval.examples(
            dataset, rows, scores["fusion"], points["fusion"][OP_B].threshold
        ),
    }
    where.report(LAB, "test.json").write_bytes(_json(report))
    complete_read(where.ledger, LAB, digest, note=f"scores {scores_sha[:16]}")
    return report


# ---------------------------------------------------------------- dataset-native


@dataclass(frozen=True, slots=True)
class NativeKMeans:
    """K-Means on the autoencoder's input; score = d / (d + FIT 99th percentile of d)."""

    centroids: NDArray[np.float64]
    scale: float

    @classmethod
    def fit(cls, matrix: NDArray[np.float32], clusters: int) -> "NativeKMeans":
        """Fit on FIT rows (seeded)."""
        estimator = KMeans(n_clusters=clusters, n_init=3, random_state=SEED).fit(matrix)
        model = cls(np.asarray(estimator.cluster_centers_, dtype=np.float64), 1.0)
        distances = model.distances(matrix)
        return cls(model.centroids, max(float(np.quantile(distances, 0.99)), 1e-12))

    def distances(self, matrix: NDArray[np.float32]) -> NDArray[np.float64]:
        """Distance of each row to its nearest centroid (in chunks)."""
        result = np.empty(len(matrix))
        squared = (self.centroids**2).sum(axis=1)
        for start in range(0, len(matrix), 50_000):
            block = matrix[start : start + 50_000].astype(np.float64)
            values = (block**2).sum(axis=1)[:, None] - 2 * block @ self.centroids.T + squared
            result[start : start + len(block)] = np.sqrt(np.maximum(values.min(axis=1), 0.0))
        return result

    def scores(self, matrix: NDArray[np.float32]) -> NDArray[np.float64]:
        """Bounded score in [0, 1), 0.5 at the FIT 99th percentile."""
        distances = self.distances(matrix)
        return np.asarray(distances / (distances + self.scale), dtype=np.float64)

    def to_bytes(self) -> bytes:
        """Centroids and scale, for the artifact checksum."""
        buffer = io.BytesIO()
        np.savez(buffer, centroids=self.centroids, scale=np.asarray([self.scale]))
        return buffer.getvalue()

    @classmethod
    def from_bytes(cls, data: bytes) -> "NativeKMeans":
        """Read :meth:`to_bytes` output (no pickle)."""
        with np.load(io.BytesIO(data), allow_pickle=False) as arrays:
            return cls(np.asarray(arrays["centroids"]), float(arrays["scale"][0]))


@dataclass(frozen=True, slots=True)
class NativeCandidate:
    """Every fitted native model (the frozen one names its variant, k and weights)."""

    preprocessing: NativePreprocessing
    forests: Mapping[str, NativeForest]
    autoencoder: NativeAutoencoder
    kmeans: Mapping[int, NativeKMeans]

    def forest_matrix(self, variant: str, data: TabularDataset) -> NDArray[np.float32]:
        """Forest input of a variant: raw values or signed log1p."""
        return self.preprocessing.encoded(data, log=variant == "log1p").astype(np.float32)

    def columns(self, data: TabularDataset) -> dict[str, NDArray[np.float64]]:
        """Every candidate detector's score on ``data``."""
        ae_input = self.preprocessing.autoencoder_matrix(data)
        columns = {
            f"isolation_forest:{variant}": forest.scores(self.forest_matrix(variant, data))
            for variant, forest in self.forests.items()
        }
        columns["autoencoder"] = self.autoencoder.scores(ae_input)
        for k, model in self.kmeans.items():
            columns[f"kmeans:{k}"] = model.scores(ae_input)
        return columns


def combine(
    columns: Mapping[str, NDArray[np.float64]], weights: Mapping[str, float]
) -> NDArray[np.float64]:
    """Weighted mean of complete detector scores (every detector available)."""
    return np.asarray(sum(weights[name] * columns[name] for name in weights), dtype=np.float64)


def validate_native(where: runner.Paths) -> str:
    """Fit every candidate on CICIDS-2017 FIT, choose on VAL, freeze (plan §1.4)."""
    phase7 = runner.Paths(
        out=PHASE7 / "detection", cache=PHASE7 / "cache", datasets=PHASE7 / "datasets"
    )
    _, split_doc, manifest_sha = runner._committed(phase7, "cicids2017")
    root = public_root()
    monday, calibration_mask = runner._monday(root)
    partitions = split_doc["partitions"]
    _require(
        ids_sha256(monday.take(~calibration_mask).row_ids()) == partitions["FIT"]["row_ids_sha256"]
        and ids_sha256(monday.take(calibration_mask).row_ids())
        == partitions["CAL"]["row_ids_sha256"],
        "Monday FIT/CAL differ from the Step 7.1 split",
    )
    fit, calibration_rows = monday.take(~calibration_mask), monday.take(calibration_mask)
    preprocessing = NativePreprocessing.fit(fit)
    forests = {
        variant: NativeForest.fit(
            preprocessing.encoded(fit, log=variant == "log1p").astype(np.float32)
        )
        for variant in FOREST_VARIANTS
    }
    selection, calibration = selection_and_calibration(
        np.arange(len(calibration_rows), dtype=np.int64)
    )
    ae_fit = preprocessing.autoencoder_matrix(fit)
    autoencoder = NativeAutoencoder.fit(
        ae_fit,
        preprocessing.autoencoder_matrix(calibration_rows.take(selection)),
        preprocessing.autoencoder_matrix(calibration_rows.take(calibration)),
        NATIVE_AE_PARAMETERS,
    )
    kmeans = {k: NativeKMeans.fit(ae_fit, k) for k in KMEANS_SIZES}
    candidate = NativeCandidate(preprocessing, forests, autoencoder, kmeans)
    del monday, fit, calibration_rows, ae_fit
    columns, validation, _ = runner._days(root, VALIDATION_DAYS, candidate.columns)
    _require(
        ids_sha256(validation.row_ids()) == partitions["VAL"]["row_ids_sha256"],
        "VAL rows differ from the Step 7.1 split",
    )
    truth = validation.binary
    searched: list[dict[str, Any]] = []
    best: tuple[float, str, int, dict[str, float]] | None = None
    for variant, k in itertools.product(FOREST_VARIANTS, KMEANS_SIZES):
        names = (f"isolation_forest:{variant}", "autoencoder", f"kmeans:{k}")
        default = {names[0]: 0.4, names[1]: 0.4, names[2]: 0.2}
        weights, value, _ = select_weights(names, truth, lambda w: combine(columns, w), default)
        searched.append({"forest": variant, "k": k, "weights": weights, "val_pr_auc": value})
        if best is None or value > best[0]:
            best = (value, variant, k, weights)
    assert best is not None  # noqa: S101 - the search is never empty
    value, variant, k, weights = best
    fused = combine(columns, weights)
    threshold = max_f1_threshold(fused, truth)
    single = {
        name: {"roc_auc": roc_auc(ranked(values, truth)), "pr_auc": pr_auc(ranked(values, truth))}
        for name, values in columns.items()
    }
    artifacts = runner._store(
        where,
        NATIVE,
        {
            "preprocessing.json": preprocessing.model_dump_json().encode(),
            "forest.skops": sio.dumps(forests[variant].estimator),
            "forest.json": json.dumps(
                {"threshold": forests[variant].threshold, "variant": variant}
            ).encode(),
            **{
                name: data
                for name, data in runner._native_artifacts(
                    preprocessing, forests[variant], autoencoder
                ).items()
                if name.startswith("autoencoder")
            },
            "kmeans.npz": kmeans[k].to_bytes(),
        },
    )
    scores_sha = runner._save_scores(
        where.artifact(NATIVE, "validation_scores.npz"),
        truth=truth,
        family=validation.family,
        row_ids=validation.row_ids(),
        fusion=fused,
        **{name.replace(":", "_"): values for name, values in columns.items()},
    )
    report = {
        "stage": "validation",
        "partition": "CICIDS-2017 VAL (Tuesday, Wednesday)",
        "scores_sha256": scores_sha,
        "chosen": {"forest": variant, "k": k, "weights": weights, "val_pr_auc": value},
        "search": searched,
        "single_detectors_on_val": single,
        "fusion_val": {
            "roc_auc": roc_auc(ranked(fused, truth)),
            "pr_auc": value,
            "op_b": threshold,
        },
        "autoencoder_training": autoencoder.summary.model_dump(),
    }
    chosen = {"isolation_forest": f"isolation_forest:{variant}", "kmeans": f"kmeans:{k}"}
    return _freeze(
        where,
        NATIVE,
        manifest_sha256=manifest_sha,
        split_sha256=split_doc["split_sha256"],
        detectors={
            "fusion": FrozenDetector(
                identity=f"dataset-native IF ({variant}) + AE + K-Means (k={k}), weighted mean",
                artifacts=artifacts,
                thresholds={OP_B: Threshold(threshold=threshold, strict=False)},
            )
        },
        fusion={
            "forest_variant": variant,
            "kmeans_k": float(k),
            "if_weight": weights[chosen["isolation_forest"]],
            "ae_weight": weights["autoencoder"],
            "kmeans_weight": weights[chosen["kmeans"]],
        },
        validation=report,
    )


def test_external(where: runner.Paths) -> dict[str, Any]:
    """Read the nine CSE-CIC-IDS2018 files once with the frozen native candidate."""
    manifest, digest = read_manifest(where.report(NATIVE, "freeze.json"))
    detector = manifest.detectors["fusion"]
    artifacts = runner._load(where, NATIVE, detector.artifacts)
    preprocessing, forest, autoencoder = runner._native_models(artifacts)
    kmeans = NativeKMeans.from_bytes(artifacts["kmeans.npz"])
    variant = str(manifest.fusion["forest_variant"])
    k = int(float(manifest.fusion["kmeans_k"] or 0))
    weights = {
        f"isolation_forest:{variant}": float(manifest.fusion["if_weight"] or 0),
        "autoencoder": float(manifest.fusion["ae_weight"] or 0),
        f"kmeans:{k}": float(manifest.fusion["kmeans_weight"] or 0),
    }
    candidate = NativeCandidate(preprocessing, {variant: forest}, autoencoder, {k: kmeans})
    threshold = detector.thresholds[OP_B].threshold
    status = begin_read(where.ledger, EXTERNAL, digest)
    base = public_root() / cse_cic_ids2018.SUBDIRECTORY
    fused_parts: list[NDArray[np.float64]] = []
    light: list[TabularDataset] = []
    parsing: dict[str, Any] = {}
    for index, name in enumerate(cse_cic_ids2018.FILES):
        parsed = cse_cic_ids2018.parse_file(base / name, source_index=index)
        columns = candidate.columns(parsed.dataset)
        fused_parts.append(combine(columns, weights))
        light.append(_without_features(parsed.dataset))
        parsing[name] = {
            "rows": len(parsed.dataset),
            "repeated_headers": parsed.repeated_headers,
            "excluded_nonfinite": parsed.excluded_nonfinite,
            "excluded_by_label": parsed.excluded_by_label,
        }
        del parsed, columns
    fused = np.concatenate(fused_parts)
    data = concatenate(light)
    truth = data.binary
    flagged = fused >= threshold if threshold is not None else np.zeros(len(fused), dtype=bool)
    families: dict[str, Any] = {}
    for family in sorted(set(data.family.tolist())):
        mask = data.family == family
        families[family] = {
            "rows": int(mask.sum()),
            "flagged": int(flagged[mask].sum()),
            "share_flagged": float(flagged[mask].mean()),
        }
    benign = truth == 0
    scores_sha = runner._save_scores(
        where.artifact(EXTERNAL, "test_scores.npz"), truth=truth, family=data.family, fusion=fused
    )
    report = {
        "stage": "external-test",
        "dataset": "CSE-CIC-IDS2018, nine processed files",
        "freeze_sha256": digest,
        "ledger_status": status,
        "independent": status == "first",
        "scores_sha256": scores_sha,
        "rows": len(truth),
        "malicious": int(truth.sum()),
        "parsing": parsing,
        "fusion": {
            "roc_auc": roc_auc(ranked(fused, truth)),
            "pr_auc": pr_auc(ranked(fused, truth)),
            "op_b_threshold": threshold,
            "recall_at_op_b": float(flagged[~benign].mean()) if (~benign).any() else None,
            "fpr_at_op_b": float(flagged[benign].mean()) if benign.any() else None,
            "precision_at_op_b": float(truth[flagged].mean()) if flagged.any() else None,
        },
        "families_at_op_b": families,
        "bar": "fused ROC-AUC >= 0.80 (plan §1.6)",
    }
    where.report(EXTERNAL, "test.json").parent.mkdir(parents=True, exist_ok=True)
    where.report(EXTERNAL, "test.json").write_bytes(_json(report))
    complete_read(where.ledger, EXTERNAL, digest, note=f"scores {scores_sha[:16]}")
    return report


def _without_features(data: TabularDataset) -> TabularDataset:
    """Labels and row ids only (memory bounded by one file's features)."""
    return TabularDataset(
        dataset_id=data.dataset_id,
        sources=data.sources,
        feature_names=(),
        numeric=np.empty((len(data), 0)),
        categorical_names=(),
        categorical=np.empty((len(data), 0), dtype=np.str_),
        labels=data.labels,
        binary=data.binary,
        family=data.family,
        source=data.source,
        row=data.row,
    )


STAGES: Final[Mapping[str, Callable[[runner.Paths], object]]] = {
    "validate-lab": validate_lab,
    "test-lab": test_lab,
    "validate-native": validate_native,
    "test-external": test_external,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Run one stage; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("stage", choices=sorted(STAGES))
    args = parser.parse_args(argv)
    try:
        result = STAGES[args.stage](paths())
    except LockedTestError as error:
        print(f"refused: {error}", file=sys.stderr)  # noqa: T201
        return 3
    except (ValueError, OSError) as error:
        print(f"error: {type(error).__name__}: {error}", file=sys.stderr)  # noqa: T201
        return 2
    print(result if isinstance(result, str) else json.dumps(result, indent=2, default=str)[:4000])  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())
