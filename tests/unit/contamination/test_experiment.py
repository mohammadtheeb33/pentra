"""The training-contamination experiment (development tool, visible data only)."""

import random

import numpy as np
import pytest

from ml.evaluation.contamination.experiment import (
    Settings,
    by_entity_cap,
    by_rules,
    contaminate,
    measure,
    pools,
    run,
)
from ml.evaluation.level3.flows import FlowTable
from ml.evaluation.level3e.pipeline import Dataset, windows
from ml.evaluation.level3e.protocol import Protocol
from packages.config import Environment, FeatureGeneratorSettings, FusionSettings
from packages.detection_lifecycle.clean import window_safety_rules
from tests.unit.fusion.window_samples import SCAN, window

BASE = 1_762_000_000.0
HOURS = 8


def _vectors(count: int, entity: str = "ip:10.0.0.5") -> list:  # type: ignore[type-arg]
    return [window(minute, entity=entity) for minute in range(count)]


def test_contamination_reaches_the_rate_or_reports_what_it_could() -> None:
    benign, malicious = _vectors(80), _vectors(40, "ip:10.0.0.6")
    mixed, added = contaminate(benign, malicious, 0.2)
    assert (len(mixed), added) == (100, 20)
    assert contaminate(benign, malicious, 0.0)[1] == 0
    mixed, added = contaminate(benign, malicious, 0.5)  # 80 wanted, 40 exist
    assert added == 40
    assert added / len(mixed) == pytest.approx(1 / 3)


def test_the_rules_drop_what_they_fire_on_and_the_cap_bounds_each_address() -> None:
    danger = window_safety_rules(
        FusionSettings.model_validate(
            {
                "app_env": Environment.TEST,
                "fusion_algorithm": "weighted-mean-v7",
                "fusion_input": "windows",
            }
        )
    )
    quiet, scan = window(0), window(1, SCAN)
    assert by_rules([quiet, scan], danger) == [quiet]
    rows = [*_vectors(90), *_vectors(10, "ip:10.0.0.7")]
    capped = by_entity_cap(rows, 0.05)
    assert sum(row.host_id == "ip:10.0.0.5" for row in capped) == 5
    assert sum(row.host_id == "ip:10.0.0.7" for row in capped) == 5


def test_measures_are_threshold_free_and_per_family() -> None:
    test = [(None, 0, "benign")] * 200 + [(None, 1, "scan")] * 40 + [(None, 1, "rare")] * 5
    scores = [0.1 + 0.001 * index for index in range(200)] + [0.9] * 40 + [0.05] * 5
    found = measure(scores, test, minimum=30)
    assert found["families"]["scan"]["auc"] == 1.0
    assert found["families"]["scan"]["recall_at_1pct_fpr"] == 1.0
    assert found["families"]["rare"] == {"windows": 5, "auc": None}
    assert 0.8 < found["auc"] < 1.0


def _table() -> FlowTable:
    rng = random.Random(4)
    rows: list[tuple[float, str, str, int, int, int, int, str]] = []
    for host in range(1, 6):
        moment = BASE + host * 7
        while moment < BASE + HOURS * 3_600:
            sent = rng.randint(300, 3_000)
            rows.append(
                (
                    moment,
                    f"10.0.0.{host}",
                    f"203.0.113.{rng.randint(1, 5)}",
                    443,
                    sent,
                    sent * 4,
                    0,
                    "normal",
                )
            )
            moment += rng.uniform(80, 160)
    for at in (0.2, 0.3, 0.85):  # scans inside TRAIN (the contamination) and in TEST
        start = BASE + HOURS * 3_600 * at
        for port in range(400):
            rows.append((start + port * 0.25, "10.0.0.5", "10.0.0.9", 1 + port, 60, 0, 1, "scan"))
    rows.sort()
    size = len(rows)
    return FlowTable(
        start=np.asarray([row[0] for row in rows], dtype=np.float64),
        end=np.asarray([row[0] + 0.5 for row in rows], dtype=np.float64),
        protocol=np.asarray(["tcp"] * size, dtype=object),
        src=np.asarray([row[1] for row in rows], dtype=object),
        sport=np.full(size, 50_000, dtype=np.int32),
        dst=np.asarray([row[2] for row in rows], dtype=object),
        dport=np.asarray([row[3] for row in rows], dtype=np.int32),
        sent=np.asarray([row[4] for row in rows], dtype=np.int64),
        received=np.asarray([row[5] for row in rows], dtype=np.int64),
        label=np.asarray([row[6] for row in rows], dtype=np.int8),
        family=np.asarray([row[7] for row in rows], dtype=object),
    )


def test_the_experiment_runs_end_to_end_and_the_rules_remove_part_of_the_injected_scans() -> None:
    generator = FeatureGeneratorSettings.model_validate({"app_env": Environment.TEST})
    kept = windows(
        "contamination",
        _table(),
        Dataset("synthetic", ("10.0.0.0/24",)),
        Protocol(min_windows=(300, 100, 100)),
        generator,
    )
    assert kept.periods is not None
    settings = Settings(rates=(0.0, 0.05), fit_max=2_000)
    data = pools(kept, settings)
    assert data.report["train_malicious_available"] > 0
    assert data.report["test_families"].get("scan", 0) > 0
    report = run(data, settings, families=("isolation_forest",), methods=("none", "rules"))
    rows = {(row["rate"], row["method"]): row for row in report["results"]}
    assert rows[(0.0, "none")]["residual_malicious"] == 0
    assert rows[(0.05, "none")]["residual_malicious"] > 0
    # The rules exclude the scanning windows only: a window is labelled malicious for an
    # hour after a malicious flow (annex H-d), while the scan shows in its 5-minute features.
    assert rows[(0.05, "rules")]["residual_malicious"] < rows[(0.05, "none")]["residual_malicious"]
    assert all(0.0 <= row["auc"] <= 1.0 for row in report["results"])
    assert report["settings"]["rates"] == (0.0, 0.05)
