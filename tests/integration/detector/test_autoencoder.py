"""Three independent detector workers consume one real persisted feature on Kafka."""

import asyncio

import pytest

from apps.detector.service import DetectorService
from apps.detector.settings import (
    AutoencoderServiceSettings,
    DetectorServiceSettings,
    StatisticalServiceSettings,
)
from ml.datasets.features import DatabaseFeatureSource
from ml.training.registered import train_registered as train_forest
from ml.training.registered_autoencoder import train_registered as train_ae
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.detection.model import ForestParameters
from packages.kafka import ConsumerRecordLike, KafkaProducer, Topic, deserialize_envelope
from packages.model_registry.autoencoder import AutoencoderValidator
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.isolation_forest import IsolationForestValidator
from packages.model_registry.service import ModelRegistry
from packages.statistical.history import DatabaseBaselineSource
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


async def test_three_workers_publish_separate_scores_for_same_input(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vectors = await store_training_history(migrated_database)
    registry = ModelRegistry(
        migrated_database,
        MemoryStorage(),
        validators={
            "isolation_forest": IsolationForestValidator(),
            "autoencoder": AutoencoderValidator(),
        },
    )
    audit = AuditContext(actor="integration-test", reason="Synthetic three-detector test")
    forest_key = ModelKey(
        model_type="isolation_forest", model_name="isolation_forest", version="forest-v1"
    )
    ae_key = ModelKey(model_type="autoencoder", model_name="autoencoder", version="ae-v1")
    forest, forest_entry = await train_forest(
        DatabaseFeatureSource(migrated_database),
        registry,
        key=forest_key,
        plan=PLAN,
        parameters=ForestParameters(n_estimators=8),
        audit=audit,
    )
    ae, ae_entry = await train_ae(
        DatabaseFeatureSource(migrated_database),
        registry,
        key=ae_key,
        plan=PLAN,
        parameters=AEParameters(hidden_dims=(8, 4), latent_dim=2, epochs=2),
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal",
            reason="Synthetic extracted history",
            host_ids=("training-host",),
        ),
        audit=audit,
    )
    await registry.activate_version(forest_key, audit=audit)
    await registry.activate_version(ae_key, audit=audit)
    assert (await registry.get_active_version("isolation_forest")).id == forest_entry.id
    assert (await registry.get_active_version("autoencoder")).id == ae_entry.id
    offsets = await end_offsets(kafka_settings, [Topic.FEATURES])
    for suffix in ("if", "stats", "ae"):
        await commit_group_offsets(kafka_settings, f"{unique_group}-{suffix}", offsets)
    output_start = await end_offsets(kafka_settings, [Topic.DETECTOR_SCORES])
    for name, value in {
        "DETECTOR_CONSUMER_GROUP": f"{unique_group}-if",
        "STATISTICAL_CONSUMER_GROUP": f"{unique_group}-stats",
        "AUTOENCODER_CONSUMER_GROUP": f"{unique_group}-ae",
        "DETECTOR_MODEL_VERSION": "forest-v1",
        "AUTOENCODER_MODEL_VERSION": "ae-v1",
        "DETECTOR_POLL_TIMEOUT_MS": "100",
        "DETECTOR_HEALTH_PORT": "0",
        "STATISTICAL_HEALTH_PORT": "0",
        "AUTOENCODER_HEALTH_PORT": "0",
        "SUPABASE_SERVICE_ROLE_KEY": "unused-memory-storage-test",
    }.items():
        monkeypatch.setenv(name, value)
    workers = (
        DetectorService.from_registry(load_settings(DetectorServiceSettings), registry),
        DetectorService.from_statistical(
            load_settings(StatisticalServiceSettings), DatabaseBaselineSource(migrated_database)
        ),
        DetectorService.from_autoencoder(load_settings(AutoencoderServiceSettings), registry),
    )
    stop = asyncio.Event()
    running = [asyncio.create_task(worker.run(stop)) for worker in workers]
    vector = vectors[-1]
    try:
        await producer.publish(
            Topic.FEATURES,
            vector.to_envelope(producer="feature-generator", trace_id="a" * 32),
            key=vector.host_id,
        )
        outputs = []
        for family in ("isolation_forest", "statistical", "autoencoder"):

            def matches(record: ConsumerRecordLike, kind: str = family) -> bool:
                value = deserialize_envelope(record.value)
                return value.event_type == f"detector.{kind}_scored" and value.payload.get(
                    "feature_vector_id"
                ) == str(vector.id)

            found = await read_until(kafka_settings, output_start, matches)
            output = deserialize_envelope(found.value)
            outputs.append(output)
            assert output.trace_id == "a" * 32
            assert found.key == vector.host_id.encode()
        assert len({output.event_id for output in outputs}) == 3
        assert (
            outputs[0].payload["anomaly_score"]
            == forest.model.score(vector.to_vector()).anomaly_score
        )
        assert outputs[1].payload["insufficient_history"] is False
        assert (
            outputs[2].payload["autoencoder_anomaly_score"]
            == ae.model.score(vector.to_vector()).anomaly_score
        )
        assert outputs[2].payload["registry_version_id"] == str(ae_entry.id)
        assert "statistical_anomaly_score" not in outputs[2].payload
    finally:
        stop.set()
        await asyncio.wait_for(asyncio.gather(*running), timeout=WAIT_SECONDS)
