"""Executed path: stored features -> training -> artifact -> Kafka detector -> anomaly score."""

import asyncio
from pathlib import Path

import pytest

from apps.detector.service import DetectorService
from apps.detector.settings import DetectorServiceSettings
from ml.datasets.features import DatabaseFeatureSource
from ml.training.isolation_forest import train_from_source
from ml.training.registered import train_registered
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.detection.artifacts import LocalArtifactStore, serialize_model
from packages.detection.model import ForestParameters
from packages.kafka import KafkaProducer, Topic, deserialize_envelope
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.isolation_forest import IsolationForestValidator
from packages.model_registry.service import ModelRegistry
from tests.integration.database.test_feature_training import store_training_history
from tests.integration.kafka.helpers import (
    WAIT_SECONDS,
    commit_group_offsets,
    end_offsets,
    read_until,
)
from tests.unit.detection.samples import PLAN
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.integration


@pytest.mark.parametrize("registered", [False, True])
async def test_trained_artifact_scores_existing_feature_envelopes_on_real_kafka(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    registered: bool,
) -> None:
    vectors = await store_training_history(migrated_database)
    entry = None
    registry = ModelRegistry(
        migrated_database,
        MemoryStorage(),
        validators={"isolation_forest": IsolationForestValidator()},
    )
    if registered:
        key = ModelKey(
            model_type="isolation_forest", model_name="isolation_forest", version="integration-v1"
        )
        audit = AuditContext(actor="test-operator", reason="Kafka runtime integration verification")
        result, entry = await train_registered(
            DatabaseFeatureSource(migrated_database),
            registry,
            key=key,
            plan=PLAN,
            parameters=ForestParameters(n_estimators=8),
            audit=audit,
        )
        await registry.activate_version(key, audit=audit)
    else:
        result = await train_from_source(
            DatabaseFeatureSource(migrated_database),
            plan=PLAN,
            model_version="integration-v1",
            parameters=ForestParameters(n_estimators=8),
        )
        store = LocalArtifactStore(tmp_path)
        await store.write("integration-v1", serialize_model(result.model))
    await commit_group_offsets(
        kafka_settings, unique_group, await end_offsets(kafka_settings, [Topic.FEATURES])
    )
    output_start = await end_offsets(kafka_settings, [Topic.DETECTOR_SCORES])
    monkeypatch.setenv("MODEL_LOCAL_CACHE", str(tmp_path))
    monkeypatch.setenv("DETECTOR_MODEL_VERSION", "integration-v1")
    monkeypatch.setenv("DETECTOR_CONSUMER_GROUP", unique_group)
    monkeypatch.setenv("DETECTOR_POLL_TIMEOUT_MS", "100")
    monkeypatch.setenv("DETECTOR_HEALTH_PORT", "0")
    settings = load_settings(DetectorServiceSettings)
    service = (
        DetectorService.from_registry(settings, registry)
        if registered
        else DetectorService.from_settings(settings)
    )
    stop = asyncio.Event()
    running = asyncio.create_task(service.run(stop))
    vector = vectors[-1]
    try:
        await producer.publish(
            Topic.FEATURES,
            vector.to_envelope(producer="feature-generator", trace_id="a" * 32),
            key=vector.host_id,
        )
        record = await read_until(
            kafka_settings,
            output_start,
            lambda r: (
                deserialize_envelope(r.value).payload.get("feature_vector_id") == str(vector.id)
            ),
        )
        output = deserialize_envelope(record.value)
        assert output.event_type == "detector.isolation_forest_scored"
        assert output.trace_id == "a" * 32
        assert (
            output.payload["anomaly_score"] == result.model.score(vector.to_vector()).anomaly_score
        )
        assert output.payload["raw_score"] == result.model.score(vector.to_vector()).raw_score
        assert output.payload["model_version"] == "integration-v1"
        assert output.payload["event_id"] == str(vector.event_id)
        if entry is not None:
            assert output.payload["registry_version_id"] == str(entry.id)
        assert record.key == vector.host_id.encode()
    finally:
        stop.set()
        await asyncio.wait_for(running, timeout=WAIT_SECONDS)
