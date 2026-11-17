"""Incident grouping of zero-day decisions: episodes, false incidents and pooling."""

import numpy as np
import pytest

from ml.evaluation.detection import incidents


def test_groups_split_by_key_and_minute() -> None:
    key = np.asarray([1, 1, 1, 2], dtype=np.int64)
    start = np.asarray([0, 59, 60, 0], dtype=np.int64)
    group = incidents.group_codes(key, start)
    assert group[0] == group[1]
    assert len(set(group.tolist())) == 3


def test_incident_counts() -> None:
    #           episode A (detected)  episode B (missed)  false incident  quiet benign
    group = np.asarray([1, 1, 2, 2, 3, 3, 4], dtype=np.uint64)
    held = np.asarray([True, False, True, True, False, False, False], dtype=np.bool_)
    flagged = np.asarray([True, True, False, False, True, True, False], dtype=np.bool_)
    counts = incidents.incident_counts(flagged, held, group)
    assert counts == incidents.IncidentCounts(
        episodes=2, detected=1, false_incidents=1, flagged_benign_flows=3
    )


def test_a_benign_alert_inside_an_attack_episode_is_not_a_false_incident() -> None:
    group = np.asarray([7, 7], dtype=np.uint64)
    counts = incidents.incident_counts(
        np.asarray([False, True], dtype=np.bool_), np.asarray([True, False], dtype=np.bool_), group
    )
    assert counts.false_incidents == 0
    assert counts.detected == 0


def test_summary_pools_like_the_flow_level_f1() -> None:
    folds = {
        "dos": incidents.IncidentCounts(10, 9, 4, 40),
        "scan": incidents.IncidentCounts(30, 30, 6, 60),
    }
    summary = incidents.summarize_incidents(folds, active_hours=10)
    assert summary["episode_recall"] == pytest.approx(39 / 40)
    assert summary["episode_recall_macro"] == pytest.approx((0.9 + 1.0) / 2)
    assert summary["false_incidents_mean"] == 5
    assert summary["false_incidents_per_hour"] == pytest.approx(0.5)
    assert summary["benign_flows_per_false_incident"] == pytest.approx(10)
    precision = 39 / 44
    recall = 39 / 40
    assert summary["f1"] == pytest.approx(2 * precision * recall / (precision + recall))
