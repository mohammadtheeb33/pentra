"""The entity path end to end on a small synthetic network (Step 2.23).

Five internal addresses talk to a few external services for eight hours; one of them
scans an internal peer during TEST. The windows, periods, training, calibration of the
windows and enforcing decisions all run through the system's own code.
"""

import random
from datetime import timedelta

import numpy as np
import pytest

from ml.evaluation.level3.flows import FlowTable
from ml.evaluation.level3e.pipeline import Dataset, run_arm, v6_comparison, windows
from ml.evaluation.level3e.protocol import Protocol
from packages.config import Environment, FeatureGeneratorSettings

BASE = 1_762_000_000.0
HOURS = 8
DATASET = Dataset("synthetic", ("10.0.0.0/24",))
PROTOCOL = Protocol(min_windows=(300, 100, 100), fit_max=2_000)
SCAN_AT = BASE + HOURS * 3_600 * 0.85


def _table(cal_scan: bool = False) -> FlowTable:
    rng = random.Random(3)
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
    for port in range(400):  # a vertical scan of 10.0.0.9: every port unanswered
        rows.append((SCAN_AT + port * 0.25, "10.0.0.5", "10.0.0.9", 1 + port, 60, 0, 1, "scan"))
    if cal_scan:  # the same scan inside CAL, by another address
        cal_at = BASE + HOURS * 3_600 * 0.58
        for port in range(400):
            rows.append((cal_at + port * 0.25, "10.0.0.4", "10.0.0.9", 1 + port, 60, 0, 1, "scan"))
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


@pytest.fixture(scope="module")
def table() -> FlowTable:
    return _table()


def test_the_entity_path_decides_calibrated_windows_and_finds_the_scan(table: FlowTable) -> None:
    generator = FeatureGeneratorSettings.model_validate({"app_env": Environment.TEST})
    kept = windows("synthetic", table, DATASET, PROTOCOL, generator)
    assert kept.periods is not None, kept.report
    assert kept.report["entities"] == 6  # the scanned peer is an address too
    assert kept.report["out_of_scope"] == 0
    assert kept.periods.method == "span"
    report = run_arm("synthetic", kept, "label_free", PROTOCOL)
    assert report["episodes"] == 1
    assert report["episode_list"][0]["entity"] == "ip:10.0.0.5"
    assert report["episodes_detected"] == 1
    assert report["test_windows"] > 0
    assert report["daily_rates"] is False  # a TEST of hours reports raw counts only
    assert 0 <= report["operating_point"]["scale"] <= 1
    calendar = report["calendar"]
    assert calendar["train_hours"]  # the diagnostic of hours TRAIN did not cover
    assert calendar["covered"]["benign_windows"] + calendar["uncovered"]["benign_windows"] > 0


def test_the_frozen_v6_runs_on_the_same_flows_and_periods(table: FlowTable) -> None:
    generator = FeatureGeneratorSettings.model_validate({"app_env": Environment.TEST})
    kept = windows("synthetic", table, DATASET, PROTOCOL, generator)
    assert kept.periods is not None
    found = v6_comparison("synthetic", table, kept.periods, arms=("label_free",))
    assert found["flows"] == len(table)
    arm = found["arms"]["label_free"]
    assert "episode_list" not in arm
    assert "error" in arm or "false_incidents" in arm


def test_the_lean_window_pass_equals_the_offline_path_over_every_event(table: FlowTable) -> None:
    """Rebuilding one address's records at a time gives exactly the offline path's windows."""
    from ml.evaluation.detection.windows_v5 import entity_windows
    from ml.evaluation.level3e.pipeline import _event
    from packages.features.entity import EntityScope
    from packages.features.windows import tick_ceil

    generator = FeatureGeneratorSettings.model_validate({"app_env": Environment.TEST})
    kept = windows("synthetic", table, DATASET, PROTOCOL, generator)
    events = [_event("synthetic", table, row, unidirectional=False) for row in range(len(table))]
    tick = timedelta(seconds=generator.feature_generator_entity_tick_seconds)
    expected = entity_windows(
        sorted(events, key=lambda event: (event.received_at, event.timestamp)),
        EntityScope.of(DATASET.cidrs),
        network_id=kept.network,
        tick_seconds=tick.total_seconds(),
        lateness_seconds=generator.feature_generator_allowed_lateness_seconds,
        first_tick=tick_ceil(min(event.timestamp for event in events), tick),
        last_tick=tick_ceil(max(event.timestamp for event in events), tick),
    )
    assert len(expected) == len(kept.decisions)
    assert {v.id: v.features for v in expected} == {
        d.vector.id: d.vector.features for d in kept.decisions
    }


def test_an_attack_in_cal_is_reviewed_out_and_the_calibration_succeeds() -> None:
    """Annex H-e, amendment 1: CAL's confirmed-malicious incident leaves CAL."""
    flows = _table(cal_scan=True)
    generator = FeatureGeneratorSettings.model_validate({"app_env": Environment.TEST})
    kept = windows("synthetic-cal", flows, DATASET, PROTOCOL, generator)
    assert kept.periods is not None, kept.report
    report = run_arm("synthetic-cal", kept, "label_free", PROTOCOL)
    assert report["first_refusal"] is not None  # the attack broke the first calibration
    assert report["cal_review"], report
    confirmed = report["cal_review"][0]["confirmed_incidents"]
    # the scanner, and its target (an inbound scan on a window labelled malicious)
    assert {item["entity"] for item in confirmed} == {"ip:10.0.0.4", "ip:10.0.0.9"}
    assert report["demoted_rules"] == []  # no rule had to be demoted
    assert report["episodes_detected"] == 1  # the TEST scan is still found
