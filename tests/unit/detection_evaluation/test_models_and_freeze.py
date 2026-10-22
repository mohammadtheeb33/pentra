"""Native benchmarks, shortcuts equal to the real ADIS code, and the locked-test ledger.

Native benchmarks fit only their partition, and the locked test is read once per frozen
candidate.
"""

from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import numpy as np
import pytest

from ml.datasets.benchmarks import lab, nsl_kdd
from ml.datasets.benchmarks.common import TabularDataset
from ml.datasets.lab_scenarios import LabScenarioConfig
from ml.evaluation.detection.freeze import (
    FreezeManifest,
    LockedTestError,
    begin_read,
    complete_read,
    invalidated,
    ledger,
    write_manifest,
)
from ml.evaluation.detection.lab import HostHistory, default_policy, default_statistics
from ml.evaluation.detection.native import (
    NativeAutoencoder,
    NativeForest,
    NativePreprocessing,
    fuse_scores,
    selection_and_calibration,
)
from ml.evaluation.detection.runner import tier_calibration
from packages.autoencoder.metadata import AEParameters
from packages.fusion.contracts import Contribution, ModelIdentity
from packages.fusion.engine import fuse
from packages.statistical.baseline import StatisticalDetector
from tests.unit.benchmarks.samples import kdd_row, write_kdd
from tests.unit.detection.samples import sample as vector_sample

TINY_AE = AEParameters(hidden_dims=(8, 4), latent_dim=2, epochs=3, batch_size=16, patience=2)


def kdd(tmp_path: Path, rows: list[str]) -> TabularDataset:
    return nsl_kdd.parse(write_kdd(tmp_path / f"{uuid4().hex}.csv", rows), source_index=0)


# ----------------------------------------------------------------------- native models


def test_preprocessing_is_fitted_on_its_partition_only(tmp_path: Path) -> None:
    fit = kdd(tmp_path, [kdd_row(src_bytes=10), kdd_row(service="ftp", src_bytes=30)])
    other = kdd(tmp_path, [kdd_row("neptune", service="telnet", src_bytes=9e9)])
    fitted = NativePreprocessing.fit(fit)
    before = fitted.model_dump()
    fitted.autoencoder_matrix(other)
    fitted.forest_matrix(other)
    assert fitted.model_dump() == before
    assert fitted.vocabulary["service"] == ("ftp", "http")
    matrix = fitted.forest_matrix(other)
    first = len(nsl_kdd.NUMERIC) + len(fitted.vocabulary["protocol_type"])
    service_columns = matrix[0, first : first + 2]
    assert service_columns.tolist() == [0.0, 0.0]  # unknown category: all zeros
    assert fitted.fitted_rows == 2


def test_native_forest_uses_the_adis_threshold_rule() -> None:
    matrix = np.random.default_rng(0).random((300, 5)).astype(np.float32)
    forest = NativeForest.fit(matrix)
    assert forest.threshold == pytest.approx(min(1.0, max(0.0, -forest.estimator.offset_)))
    scores = forest.scores(matrix)
    assert ((scores >= 0) & (scores <= 1)).all()


def test_native_autoencoder_is_deterministic_and_half_at_its_threshold() -> None:
    rng = np.random.default_rng(1)
    data = rng.normal(size=(200, 6)).astype(np.float32)
    selection, calibration = selection_and_calibration(np.arange(100, 200))
    first = NativeAutoencoder.fit(data[:100], data[selection], data[calibration], TINY_AE)
    second = NativeAutoencoder.fit(data[:100], data[selection], data[calibration], TINY_AE)
    assert first.threshold == second.threshold
    assert np.array_equal(first.scores(data), second.scores(data))
    errors = np.asarray([first.threshold])
    assert 1 / (1 + first.threshold / errors[0]) == pytest.approx(0.5)
    with pytest.raises(ValueError, match="too few"):
        selection_and_calibration(np.arange(3))


@pytest.mark.parametrize("warmup", [False, True])
def test_vectorized_fusion_equals_the_real_fuse(warmup: bool) -> None:
    policy = default_policy()
    rng = np.random.default_rng(3)
    vector = vector_sample(1)
    for _ in range(50):
        values = rng.random(3)

        def part(name: str, score: float | None) -> Contribution:
            return Contribution(
                score=score,
                missing_reason=None if score is not None else "insufficient_history",
                model=ModelIdentity(name=name, version="v"),
                result_id=uuid4(),
                result=None,
            )

        stat = None if warmup else float(values[2])
        real = fuse(
            vector,
            {
                "isolation_forest": part("isolation_forest", float(values[0])),
                "autoencoder": part("autoencoder", float(values[1])),
                "statistical": part("statistical", stat),
            },
            policy,
        ).final_anomaly_score
        ours = fuse_scores(
            policy,
            np.asarray([values[0]]),
            np.asarray([values[1]]),
            None if warmup else np.asarray([values[2]]),
        )[0]
        assert ours == pytest.approx(real, abs=1e-12)


def test_tier_calibration_gives_ordered_thresholds() -> None:
    rng = np.random.default_rng(5)
    truth = (rng.random(3000) < 0.1).astype(np.int8)
    scores = np.clip(rng.normal(0.3, 0.1, 3000) + truth * 0.5, 0, 1)
    tiers = tier_calibration(scores, truth, [str(i) for i in range(3000)], default_policy())
    values = [tiers[f"OP-C {tier}"].threshold for tier in ("rate_limit", "block", "isolate")]
    assert all(value is not None for value in values)
    assert values == sorted(values)  # type: ignore[type-var]


# ----------------------------------------------------------------- statistical history


def test_preselected_history_scores_like_the_full_history() -> None:
    built = lab.build(
        LabScenarioConfig(
            run_id="p7-history-test",
            start=datetime(2026, 1, 5, tzinfo=UTC),
            duration_minutes=36 * 60,
            hosts=2,
            benign_interval_seconds=120.0,
            attacks=4,
            seed=2,
        )
    )
    history = HostHistory(built.vectors)
    settings = default_statistics()
    detector = StatisticalDetector(settings)
    full = [vector.to_vector() for vector in built.vectors]
    for current in built.vectors[::97]:
        preselected = history.candidates(current, settings.statistical_history_seconds)
        expected = detector.score(current.to_vector(), full)
        assert detector.score(current.to_vector(), preselected) == expected


# ------------------------------------------------------------------ freeze and ledger


def manifest() -> FreezeManifest:
    return FreezeManifest(
        plan="test",
        dataset_id="nsl_kdd",
        dataset_manifest_sha256="a" * 64,
        split_sha256="b" * 64,
        git_commit="c",
        git_dirty=False,
        runtime={},
        detectors={},
        fusion={},
        validation_report_sha256="d" * 64,
        created_at="2026-10-05T00:00:00+00:00",
    )


def test_a_freeze_manifest_is_never_replaced(tmp_path: Path) -> None:
    path = tmp_path / "freeze.json"
    digest = write_manifest(path, manifest())
    assert len(digest) == 64
    with pytest.raises(LockedTestError, match="already exists"):
        write_manifest(path, manifest())


def test_the_locked_test_is_read_once_unless_forced_and_invalidated(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    assert begin_read(path, "nsl_kdd", "f" * 64) == "first"
    complete_read(path, "nsl_kdd", "f" * 64)
    with pytest.raises(LockedTestError, match="already read"):
        begin_read(path, "nsl_kdd", "f" * 64)
    assert not invalidated(path, "nsl_kdd", "f" * 64)
    assert begin_read(path, "nsl_kdd", "f" * 64, force=True) == "invalidated"
    assert invalidated(path, "nsl_kdd", "f" * 64)
    assert [entry.status for entry in ledger(path)] == [
        "read_started",
        "evaluated",
        "invalidated",
        "read_started",
    ]
    # Another candidate (or dataset) has its own first read.
    assert begin_read(path, "nsl_kdd", "e" * 64) == "first"
    assert begin_read(path, "cicids2017", "f" * 64) == "first"


def test_an_interrupted_read_still_counts(tmp_path: Path) -> None:
    path = tmp_path / "ledger.jsonl"
    begin_read(path, "adis_lab_v1", "a" * 64)  # crashed before completing
    with pytest.raises(LockedTestError):
        begin_read(path, "adis_lab_v1", "a" * 64)


def test_incidents_use_the_operating_points_strictness() -> None:
    # Regression (found before any locked-test read): incidents counted score >= t for a
    # strict point, so the statistical detector's "score > 0" counted every attack.
    from ml.evaluation.detection.lab import incidents

    built = lab.build(
        LabScenarioConfig(
            run_id="p7-incident-test",
            start=datetime(2026, 1, 5, tzinfo=UTC),
            duration_minutes=240,
            hosts=2,
            benign_interval_seconds=300.0,
            attacks=3,
            seed=4,
        )
    )
    rows = list(built.vectors)
    zeros = np.zeros(len(rows))
    strict = incidents(built, rows, zeros, 0.0, strict=True)
    inclusive = incidents(built, rows, zeros, 0.0, strict=False)
    assert strict["detected"] == 0
    assert inclusive["detected"] == inclusive["attacks"] == 3
