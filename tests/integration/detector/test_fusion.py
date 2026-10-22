"""Complete Phase 2: real feature-generation and fusion workers, database and Kafka."""

import asyncio
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from apps.detector.fusion_service import fusion_service
from apps.detector.settings import FusionServiceSettings
from apps.detector.statistical import StatisticalRuntime
from apps.feature_generator.service import FeatureGeneratorService
from apps.feature_generator.settings import FeatureGeneratorServiceSettings
from ml.datasets.features import DatabaseFeatureSource
from ml.training.registered import train_registered as train_forest
from ml.training.registered_autoencoder import train_registered as train_ae
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.models import AnomalyResultRecord, FeatureVectorRecord
from packages.database.repositories import SecurityEventRepository
from packages.detection.model import ForestParameters
from packages.events.canonical import parse_canonical_event, to_envelope
from packages.features import EventFeatureVector
from packages.fusion.contracts import FusionResult
from packages.fusion.policy import FusionPolicy
from packages.kafka import KafkaProducer, Topic, deserialize_envelope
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
from tests.unit.events.canonical.samples import authentication
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.integration


async def test_complete_phase2_security_event_to_durable_fused_kafka_result(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    await store_training_history(migrated_database)
    registry = ModelRegistry(
        migrated_database,
        MemoryStorage(),
        validators={
            "isolation_forest": IsolationForestValidator(),
            "autoencoder": AutoencoderValidator(),
        },
    )
    source = DatabaseFeatureSource(migrated_database)
    audit = AuditContext(actor="integration-test", reason="Synthetic full Phase 2 verification")
    forest_key = ModelKey(
        model_type="isolation_forest", model_name="isolation_forest", version="forest-v1"
    )
    ae_key = ModelKey(model_type="autoencoder", model_name="autoencoder", version="ae-v1")
    forest, forest_entry = await train_forest(
        source,
        registry,
        key=forest_key,
        plan=PLAN,
        parameters=ForestParameters(n_estimators=8),
        audit=audit,
    )
    ae, ae_entry = await train_ae(
        source,
        registry,
        key=ae_key,
        plan=PLAN,
        parameters=AEParameters(hidden_dims=(8, 4), latent_dim=2, epochs=2),
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal", reason="Synthetic normal history", host_ids=("training-host",)
        ),
        audit=audit,
    )
    await registry.activate_version(forest_key, audit=audit)
    await registry.activate_version(ae_key, audit=audit)
    for name, value in {
        "FUSION_CONSUMER_GROUP": f"{unique_group}-fusion",
        "FUSION_HEALTH_PORT": "0",
        "DETECTOR_MODEL_VERSION": "forest-v1",
        "AUTOENCODER_MODEL_VERSION": "ae-v1",
        "DETECTOR_POLL_TIMEOUT_MS": "100",
        "SUPABASE_SERVICE_ROLE_KEY": "unused-memory-storage-test",
        "FEATURE_GENERATOR_CONSUMER_GROUP": f"{unique_group}-features",
        "FEATURE_GENERATOR_HEALTH_PORT": "0",
        "FEATURE_GENERATOR_POLL_TIMEOUT_MS": "100",
        "FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS": "0",
    }.items():
        monkeypatch.setenv(name, value)
    await commit_group_offsets(
        kafka_settings,
        f"{unique_group}-fusion",
        await end_offsets(kafka_settings, [Topic.FEATURES]),
    )
    await commit_group_offsets(
        kafka_settings,
        f"{unique_group}-features",
        await end_offsets(kafka_settings, [Topic.SECURITY_EVENTS]),
    )
    output_start = await end_offsets(kafka_settings, [Topic.ANOMALIES])
    feature_start = await end_offsets(kafka_settings, [Topic.FEATURES])
    at = PLAN.test_until + timedelta(minutes=1)
    event = parse_canonical_event(
        authentication(
            host_id="training-host",
            timestamp=at.isoformat(),
            received_at=at.isoformat(),
            trace_id="c" * 32,
        )
    )
    async with migrated_database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([event])
    settings = load_settings(FusionServiceSettings)
    worker = fusion_service(settings, registry, migrated_database)
    generator = FeatureGeneratorService.from_settings(
        load_settings(FeatureGeneratorServiceSettings)
    )
    stop = asyncio.Event()
    tasks = [asyncio.create_task(worker.run(stop)), asyncio.create_task(generator.run(stop))]
    try:
        await producer.publish(
            Topic.SECURITY_EVENTS, to_envelope(event, producer="normalizer"), key=event.host_id
        )
        found = await read_until(
            kafka_settings,
            output_start,
            lambda item: (
                deserialize_envelope(item.value).payload.get("event_id") == str(event.event_id)
                and deserialize_envelope(item.value).event_type == "detector.anomaly_fused"
            ),
        )
        output = deserialize_envelope(found.value)
        feature_message = await read_until(
            kafka_settings,
            feature_start,
            lambda item: (
                deserialize_envelope(item.value).payload.get("event_id") == str(event.event_id)
            ),
        )
        feature = EventFeatureVector.from_envelope(deserialize_envelope(feature_message.value))
        statistical = await StatisticalRuntime(
            DatabaseBaselineSource(migrated_database), settings
        ).detect_async(feature)
        expected_if = forest.model.score(feature.to_vector()).anomaly_score
        expected_ae = ae.model.score(feature.to_vector()).anomaly_score
        expected_stat = statistical.statistical_anomaly_score
        data = output.payload
        assert data["feature_vector_id"] == str(feature.id)
        assert data["host_id"] == "training-host"
        assert found.key == b"training-host"
        assert output.trace_id == event.trace_id == "c" * 32
        assert data["if_score"] == expected_if
        assert data["ae_score"] == expected_ae
        assert data["stat_score"] == expected_stat
        assert data["final_anomaly_score"] == pytest.approx(
            0.4 * expected_if + 0.4 * expected_ae + 0.2 * expected_stat
        )
        assert data["effective_weights"] == FusionPolicy.from_settings(settings).weights
        assert data["fusion_version"] == FusionPolicy.from_settings(settings).version
        final = FusionResult.model_validate(
            {key: value for key, value in data.items() if key != "id"}
        )
        if_version = final.model_versions["isolation_forest"]
        ae_version = final.model_versions["autoencoder"]
        stat_version = final.model_versions["statistical"]
        assert if_version is not None
        assert if_version.registry_version_id == forest_entry.id
        assert ae_version is not None
        assert ae_version.registry_version_id == ae_entry.id
        assert stat_version is not None
        assert stat_version.version == statistical.algorithm_version
        assert not data["degraded"]
        assert data["missing_detectors"] == []
        # pentra.pdf §3 step 4: the level under the host's thresholds; the host has no
        # earlier result of this fusion version, so the base starts apply.
        assert output.event_version == 2
        assert final.level_evidence is not None
        assert final.level_evidence.context == "base"
        assert data["detection_level"] == final.level_evidence.thresholds.level(
            final.final_anomaly_score
        )
        async with asyncio.timeout(WAIT_SECONDS):
            while True:
                async with migrated_database.session() as session:
                    row = await session.get(AnomalyResultRecord, output.event_id)
                    if row is not None and row.published_at is not None:
                        assert row.payload == {
                            key: value for key, value in data.items() if key != "id"
                        }
                        assert row.feature_vector_id == feature.id
                        assert row.detection_level == data["detection_level"]
                        assert row.event_id == event.event_id
                        assert await session.get(FeatureVectorRecord, feature.id) is not None
                        break
                await asyncio.sleep(0.05)
        await producer.publish(
            Topic.FEATURES,
            feature.to_envelope(producer="replay", trace_id="d" * 32),
            key=feature.host_id,
        )
        async with asyncio.timeout(WAIT_SECONDS):
            while (
                worker._metrics.registry.get_sample_value(
                    "adis_anomalies_total", {"outcome": "duplicate"}
                )
                != 1
            ):
                if tasks[0].done():
                    tasks[0].result()
                await asyncio.sleep(0.05)
        async with migrated_database.session() as session:
            assert await session.scalar(select(func.count()).select_from(AnomalyResultRecord)) == 1
    finally:
        stop.set()
        finished = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True), timeout=WAIT_SECONDS
        )
        for outcome in finished:
            if isinstance(outcome, BaseException):
                raise outcome
