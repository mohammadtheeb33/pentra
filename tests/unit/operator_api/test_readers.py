"""Sensitive registry JSON is reduced to measured numeric values."""

from datetime import UTC, datetime
from uuid import uuid4

from apps.operator_api.readers import measured_metrics, memory_aggregate
from packages.database.models import ImmuneMemoryRecord


def test_measured_metrics_omits_paths_secrets_and_non_finite_values() -> None:
    metrics = measured_metrics(
        {
            "validation": {
                "precision": 0.87,
                "recall": 0.72,
                "artifact_path": "private://models/key",
                "service_role_key": "secret",
            },
            "test": {"roc_auc": 0.93, "loss": float("nan")},
            "training_dataset": {"path": "C:/private/data.csv"},
        }
    )
    assert metrics == {
        "validation.precision": 0.87,
        "validation.recall": 0.72,
        "test.roc_auc": 0.93,
    }


def test_memory_aggregate_reports_counts_per_action_without_metadata() -> None:
    now = datetime(2026, 10, 29, tzinfo=UTC)
    counts = {
        f"{name}_{kind}": 0
        for name in ("rate_limit", "deploy_honeypot", "block", "isolate")
        for kind in ("samples", "successes")
    }
    counts.update(block_samples=3, block_successes=2)
    row = ImmuneMemoryRecord(
        id=uuid4(),
        fingerprint_type="behavior",
        fingerprint_version=1,
        fingerprint="a" * 64,
        first_seen=now,
        last_seen=now,
        encounter_count=4,
        verified_threat_count=3,
        false_positive_count=1,
        response_sample_count=3,
        severity_rank_sum=6,
        best_action="block",
        best_action_rule="best-action-v1",
        revision=4,
        metadata_json={"note": "internal"},
        created_at=now,
        updated_at=now,
        **counts,
    )
    projected = memory_aggregate(row)
    assert "metadata" not in projected
    assert "metadata_json" not in projected
    assert projected["actions"]["block"] == {"samples": 3, "successes": 2}
    assert projected["actions"]["isolate"] == {"samples": 0, "successes": 0}
    assert projected["best_action"] == "block"
    assert projected["last_seen"] == "2026-10-29T00:00:00Z"


def test_measured_metrics_keeps_unlabelled_detector_measurements() -> None:
    metrics = measured_metrics(
        {
            "test": {
                "count": 400,
                "labeled": None,
                "labels_note": "no labels in this dataset",
                "score_mean": 0.41,
                "threshold": 0.62,
                "predicted_anomaly_ratio": 0.05,
                "threshold_ratios": {"0.5": 0.1},
            }
        }
    )
    assert metrics == {
        "test.count": 400.0,
        "test.score_mean": 0.41,
        "test.threshold": 0.62,
        "test.predicted_anomaly_ratio": 0.05,
    }
