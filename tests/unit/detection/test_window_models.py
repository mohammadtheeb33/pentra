"""Isolation Forest and Autoencoder on entity windows, feature set 5.0 (Step 2.21-a)."""

import random
from datetime import timedelta

import pytest

from apps.detector.autoencoder import AutoencoderRuntime
from apps.detector.runtime import RuntimeDetector
from ml.datasets.windows import MemoryWindowSource
from ml.training import autoencoder as ae_training
from ml.training import isolation_forest
from ml.training.split import SplitPlan, split_vectors
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.detection.errors import SchemaMismatchError
from packages.detection.preprocessing import (
    MODEL_FEATURE_SETS,
    FeaturePreprocessor,
    PreprocessingMetadata,
)
from packages.features.window_record import EntityWindowVector
from tests.unit.detection.samples import sample
from tests.unit.fusion.window_samples import START, window

ENTITIES = ("ip:10.20.0.5", "ip:10.20.0.6", "ip:10.20.0.7")
PLAN = SplitPlan(
    since=START,
    train_until=START + timedelta(days=7),
    validation_until=START + timedelta(days=8),
    test_until=START + timedelta(days=9),
    embargo_seconds=6 * 3600,
)
SMALL_AE = AEParameters(epochs=3, hidden_dims=(16, 8), latent_dim=2, batch_size=32)


def _windows() -> list[EntityWindowVector]:
    """Hourly windows of three addresses over nine days, with a little noise."""
    rng = random.Random(7)
    rows: list[EntityWindowVector] = []
    for hour in range(9 * 24):
        for entity in ENTITIES:
            flows = 20 + rng.randrange(10)
            rows.append(
                window(
                    hour * 60,
                    entity=entity,
                    out_flows_5m=flows,
                    out_peers_5m=3 + rng.randrange(3),
                    out_bytes_5m=flows * (900 + rng.randrange(200)),
                    in_flows_5m=flows // 2,
                )
            )
    return rows


def test_feature_set_5_is_a_model_input_without_its_flags() -> None:
    metadata = PreprocessingMetadata.for_version("5.0")
    assert "5.0" in MODEL_FEATURE_SETS
    assert "window_state_complete" not in metadata.matrix_feature_names
    assert "profile_complete" not in metadata.matrix_feature_names
    assert metadata.matrix_feature_names[-4:] == (
        "hour_of_day_sin",
        "hour_of_day_cos",
        "day_of_week_sin",
        "day_of_week_cos",
    )
    matrix = FeaturePreprocessor(metadata).transform([window(out_flows_5m=12)])
    assert matrix.shape == (1, len(metadata.matrix_feature_names))


def test_windows_split_like_per_event_vectors() -> None:
    splits = split_vectors(_windows(), PLAN)
    assert {type(row) for row in splits.training} == {EntityWindowVector}
    assert all(row.window_end < PLAN.train_until for row in splits.training)
    assert min(row.window_end for row in splits.validation) >= PLAN.train_until + timedelta(hours=6)


def test_an_isolation_forest_trained_on_windows_scores_windows_only() -> None:
    result = isolation_forest.train(_windows(), plan=PLAN, model_version="w1")
    assert result.model.metadata.preprocessing.feature_schema_version == "5.0"
    runtime = RuntimeDetector(result.model, log_events=False)
    quiet = window(9 * 24 * 60, out_flows_5m=25, out_peers_5m=4, out_bytes_5m=25_000)
    loud = window(9 * 24 * 60 + 1, out_flows_5m=4000, out_peers_5m=900, out_bytes_5m=9_000_000)
    scored = runtime.detect(quiet)
    assert (scored.feature_vector_id, scored.event_id) == (quiet.id, quiet.anchor_event_id)
    assert scored.feature_schema_version == "5.0"
    assert runtime.detect(loud).anomaly_score > scored.anomaly_score
    with pytest.raises(SchemaMismatchError):
        runtime.detect(sample(1))  # a per-event vector is not a window


def test_a_per_event_model_refuses_a_window() -> None:
    preprocessor = FeaturePreprocessor(PreprocessingMetadata.for_version("4.0"))
    with pytest.raises(SchemaMismatchError):
        preprocessor.transform([window()])


async def test_an_autoencoder_trained_on_vouched_addresses_scores_windows() -> None:
    source = MemoryWindowSource(_windows())
    result = await ae_training.train_from_source(
        source,
        plan=PLAN,
        model_version="w1",
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal", reason="vouched lab machines", host_ids=ENTITIES[:2]
        ),
        parameters=SMALL_AE,
        feature_schema_version="5.0",
    )
    metadata = result.model.metadata
    assert metadata.preprocessing.feature_schema_version == "5.0"
    assert metadata.training.normal_training_count == 2 * 7 * 24
    runtime = AutoencoderRuntime(result.model, log_events=False)
    quiet = window(9 * 24 * 60, entity=ENTITIES[2], out_flows_5m=25, out_bytes_5m=25_000)
    loud = window(9 * 24 * 60, entity=ENTITIES[1], out_flows_5m=4000, out_bytes_5m=9_000_000)
    assert runtime.detect(quiet).feature_schema_version == "5.0"
    assert runtime.detect(loud).anomaly_score > runtime.detect(quiet).anomaly_score
