"""Sensitive registry JSON is reduced to measured numeric values."""

from apps.operator_api.readers import measured_metrics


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
