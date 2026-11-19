"""Annex H's protocol rules, each on its own (Step 2.23)."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from ml.evaluation.level3e.protocol import (
    EntityFlows,
    PeriodTooSmallError,
    Protocol,
    episodes,
    measure,
    plan_periods,
    review,
    sample_entities,
)
from packages.fusion.incidents import IncidentPolicy
from packages.fusion.levels import DetectionLevel

START = datetime(2026, 11, 2, tzinfo=UTC)
LATENESS = timedelta(seconds=5)
INCIDENTS = IncidentPolicy(
    merge_gap=timedelta(minutes=15),
    max_duration=timedelta(hours=24),
    activity_merge_gap=timedelta(minutes=10),
)
SMALL = Protocol(min_windows=(100, 30, 30))


def _points(times: list[datetime]) -> list[tuple[datetime, datetime]]:
    return [(moment, moment + LATENESS) for moment in times]


def test_an_even_capture_keeps_annex_gs_split_by_time() -> None:
    times = [START + timedelta(minutes=index) for index in range(2_000)]
    periods = plan_periods(_points(times), SMALL)
    assert periods.method == "span"
    train, cal, test = (periods.bounds[name] for name in ("train", "cal", "test"))
    assert train[1] - train[0] == (times[-1] - times[0]) * 0.5
    assert cal[0] - train[1] == periods.embargo == (times[-1] - times[0]) * 0.02
    assert test[0] > cal[1]


def test_a_sparse_tail_moves_the_cuts_to_the_window_quantiles() -> None:
    """TON_IoT's shape: 1 % of the windows over three weeks, 99 % in the last six days."""
    sparse = [START + timedelta(hours=8 * index) for index in range(60)]
    dense_start = START + timedelta(days=21)
    dense = [dense_start + timedelta(seconds=90 * index) for index in range(6_000)]
    periods = plan_periods(_points(sparse + dense), SMALL)
    assert periods.method == "quota"
    assert all(
        periods.counts[name] >= minimum
        for name, minimum in zip(("train", "cal", "test"), SMALL.min_windows, strict=True)
    )
    # the embargo follows the dense part, not the three sparse weeks
    assert periods.embargo < timedelta(hours=3)


def test_too_few_windows_are_refused_with_their_counts_not_crashed() -> None:
    times = [START + timedelta(minutes=index) for index in range(120)]
    with pytest.raises(PeriodTooSmallError) as refused:
        plan_periods(_points(times), SMALL)
    assert refused.value.code == "PERIOD_TOO_SMALL"
    assert refused.value.report["windows"] == 120
    assert set(refused.value.report) >= {"span", "quota", "minimum"}


def _flows(rows: list[tuple[float, int, bool, str]]) -> EntityFlows:
    return EntityFlows.of(rows)


def test_a_window_label_reads_the_hour_before_its_tick() -> None:
    base = START.timestamp()
    flows = _flows([(base, 0, True, "normal"), (base + 600, 1, True, "botnet")])
    assert flows.label(START + timedelta(minutes=5)) == 0
    assert flows.label(START + timedelta(minutes=20)) == 1
    assert flows.label(START + timedelta(hours=3)) == -1  # nothing in the hour
    unknown = _flows([(base, 0, True, "normal"), (base + 60, -1, True, "unknown")])
    assert unknown.label(START + timedelta(minutes=2)) == -1


def test_episodes_split_by_the_merge_gap_and_count_only_the_primary_side() -> None:
    base = START.timestamp()
    flows = {
        "ip:10.0.0.5": _flows(
            [
                (base, 1, True, "botnet"),
                (base + 300, 1, True, "botnet"),
                (base + 300 + 16 * 60, 1, True, "scan"),  # over 15 minutes later
                (base + 400, 1, False, "botnet"),  # its victim's side, not its own episode
            ]
        ),
        "ip:10.0.0.6": _flows([(base + 100, 1, False, "botnet")]),
    }
    found = episodes(flows, (START, START + timedelta(days=1)), INCIDENTS.merge_gap)
    assert [(item.entity, sorted(item.families)) for item in found] == [
        ("ip:10.0.0.5", ["botnet"]),
        ("ip:10.0.0.5", ["scan"]),
    ]


def test_measure_finds_episodes_and_tells_false_incidents_apart() -> None:
    base = START.timestamp()
    flows = {
        "ip:10.0.0.5": _flows([(base + 3_600, 1, True, "botnet")]),
        "ip:10.0.0.7": _flows([(base + 60 * index, 0, True, "normal") for index in range(300)]),
        "ip:10.0.0.8": _flows([(base + 60 * index, -1, True, "unknown") for index in range(300)]),
    }
    at = START + timedelta(hours=1, minutes=1)
    alerts: list[tuple[datetime, str, DetectionLevel | None, int]] = [
        (at, "ip:10.0.0.5", "high", 1),  # finds the episode
        (at, "ip:10.0.0.7", "medium", 0),  # false, on confirmed benign traffic
        (at, "ip:10.0.0.8", "medium", -1),  # false, on unknown traffic
        (at + timedelta(minutes=1), "ip:10.0.0.7", "low", 0),
    ]
    report = measure(alerts, flows, (START, START + timedelta(hours=6)), INCIDENTS, uuid4())
    assert (report["episodes"], report["episodes_detected"]) == (1, 1)
    assert report["false_incidents"] == 2
    assert report["false_incidents_confirmed_benign"] == 1
    assert report["benign_windows"] == 2
    assert report["benign_medium_share"] == 0.5
    # six hours of TEST: raw counts only, no daily rate extrapolated
    assert report["daily_rates"] is False
    assert report["false_incidents_per_day"] is None
    assert report["test_hours"] == 6


def test_sampling_keeps_whole_addresses_deterministically_under_the_limit() -> None:
    counts = {f"ip:10.0.0.{index}": 100 + index for index in range(50)}
    kept = sample_entities(counts, 2_000, "net")
    assert kept == sample_entities(counts, 2_000, "net")
    assert sum(counts[name] for name in kept) <= 2_000
    assert kept != sample_entities(counts, 2_000, "other")
    assert sample_entities({"a": 5, "b": 6}, 100, "net") == {"a", "b"}


def test_the_cal_review_excludes_only_confirmed_malicious_incidents() -> None:
    at = START + timedelta(hours=2)
    levels: list[tuple[datetime, str, DetectionLevel | None, int]] = [
        (at - timedelta(minutes=10), "ip:10.0.0.5", "none", 0),  # within the merge gap
        (at, "ip:10.0.0.5", "critical", 1),  # the attacker's incident
        (at + timedelta(minutes=1), "ip:10.0.0.5", "high", 1),
        (at + timedelta(hours=3), "ip:10.0.0.5", "none", 0),  # far after: stays
        (at, "ip:10.0.0.7", "medium", 0),  # a false incident: stays
        (at + timedelta(minutes=30), "ip:10.0.0.8", "medium", -1),  # unknown: stays
    ]
    excluded, confirmed = review(levels, INCIDENTS, uuid4())
    assert excluded == {
        ("ip:10.0.0.5", at - timedelta(minutes=10)),
        ("ip:10.0.0.5", at),
        ("ip:10.0.0.5", at + timedelta(minutes=1)),
    }
    assert [item["entity"] for item in confirmed] == ["ip:10.0.0.5"]
    assert confirmed[0]["level"] == "critical"


def test_a_malicious_window_outside_the_incident_does_not_confirm_it() -> None:
    at = START + timedelta(hours=2)
    levels: list[tuple[datetime, str, DetectionLevel | None, int]] = [
        (at - timedelta(minutes=5), "ip:10.0.0.5", "none", 1),
        (at, "ip:10.0.0.5", "medium", 0),
    ]
    excluded, confirmed = review(levels, INCIDENTS, uuid4())
    assert (excluded, confirmed) == (set(), [])
