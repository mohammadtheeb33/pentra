"""The offline novelty lab: attack-shaped vectors are detected, benign stays below budget."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from ml.evaluation.detection import novelty_lab
from packages.features import FEATURE_SET_V3
from packages.fusion.novelty import NoveltyBaseline, fit_baseline

AT = datetime(2026, 10, 28, tzinfo=UTC)


def clean_set(rows: int, seed: int) -> list[novelty_lab.Vector]:
    return novelty_lab._synthetic_clean(rows, seed, FEATURE_SET_V3)


def baseline(rows: int = 4_000) -> NoveltyBaseline:
    clean = clean_set(rows, 1)
    return fit_baseline(
        FEATURE_SET_V3,
        clean[: rows // 2],
        clean[rows // 2 :],
        budgets=(0.01, 0.001, 0.0001),
        period_start=AT - timedelta(days=7),
        period_end=AT,
        created_at=AT,
    )


def test_attack_vector_lifts_only_the_named_features() -> None:
    benign: dict[str, int | float] = dict.fromkeys(baseline().features, 1)
    maxima = dict.fromkeys(benign, 10.0)
    lifted = novelty_lab.attack_vector(benign, ("unique_destination_ports_1m",), maxima, 3.0)
    assert lifted["unique_destination_ports_1m"] == 33  # 3 * (10 + 1)
    assert all(lifted[name] == 1 for name in benign if name != "unique_destination_ports_1m")


def test_every_attack_class_is_detected_while_benign_stays_near_budget() -> None:
    learned = baseline()
    benign = clean_set(2_000, seed=202)
    report = novelty_lab.evaluate(learned, benign, multiple=4.0)
    assert set(report["classes"]) == set(novelty_lab.ATTACK_FEATURES)
    for name, result in report["classes"].items():
        medium = result["budgets"]["medium"]
        assert medium["detected"] > 0.9, name
        assert medium["benign_fpr"] < 0.03, name


def test_report_is_written_and_classes_printed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "lab.json"
    assert novelty_lab.main(["--report", str(report), "--rows", "1200", "--multiple", "4"]) == 0
    assert report.exists()
    printed = capsys.readouterr().out
    assert "signature_flood" in printed
    assert "port_scan" in printed
