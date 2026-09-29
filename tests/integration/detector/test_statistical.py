"""Real persisted features and Kafka produce independent IF and statistical scores."""

import asyncio
from datetime import timedelta
from pathlib import Path

import pytest

from apps.detector.service import DetectorService
from apps.detector.settings import DetectorServiceSettings, StatisticalServiceSettings
from ml.datasets.features import DatabaseFeatureSource
from ml.training.isolation_forest import train_from_source
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.detection.artifacts import LocalArtifactStore, serialize_model
from packages.detection.model import ForestParameters
from packages.events.canonical import parse_canonical_event
from packages.features import EventFeatureVector, ObservationPoint, extract_feature_vector
from packages.kafka import KafkaProducer, Topic, deserialize_envelope
from packages.kafka.consumer import ConsumerRecordLike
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

pytestmark = pytest.mark.integration


async def test_two_workers_independently_score_real_login_spike(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
) -> None:
    vectors = await store_training_history(migrated_database)
    trained = await train_from_source(
        DatabaseFeatureSource(migrated_database),
        plan=PLAN,
        model_version="integration-v1",
        parameters=ForestParameters(n_estimators=8),
    )
    await LocalArtifactStore(tmp_path).write("integration-v1", serialize_model(trained.model))
    # Existing extraction produces the input; there is no detector-specific telemetry.
    at = vectors[-1].window_end + timedelta(minutes=6)
    events = [
        parse_canonical_event(
            authentication(
                host_id=vectors[-1].host_id,
                timestamp=(at + timedelta(milliseconds=i)).isoformat(),
                received_at=(at + timedelta(milliseconds=i)).isoformat(),
                success=False,
                failure_reason="invalid_credentials",
            )
        )
        for i in range(80)
    ]
    spike = EventFeatureVector.from_vector(
        events[-1].event_id,
        extract_feature_vector(events, ObservationPoint.for_event(events[-1])),
    )
    async with migrated_database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await FeatureVectorRepository(session).store_vectors([spike])
    offsets = await end_offsets(kafka_settings, [Topic.FEATURES])
    await commit_group_offsets(kafka_settings, unique_group, offsets)
    await commit_group_offsets(kafka_settings, f"{unique_group}-stats", offsets)
    output_start = await end_offsets(kafka_settings, [Topic.DETECTOR_SCORES])
    for name, value in {
        "MODEL_LOCAL_CACHE": str(tmp_path),
        "DETECTOR_MODEL_VERSION": "integration-v1",
        "DETECTOR_CONSUMER_GROUP": unique_group,
        "STATISTICAL_CONSUMER_GROUP": f"{unique_group}-stats",
        "DETECTOR_POLL_TIMEOUT_MS": "100",
        "DETECTOR_HEALTH_PORT": "0",
        "STATISTICAL_HEALTH_PORT": "0",
    }.items():
        monkeypatch.setenv(name, value)
    forest = DetectorService.from_settings(load_settings(DetectorServiceSettings))
    statistics = DetectorService.from_statistical(
        load_settings(StatisticalServiceSettings), DatabaseBaselineSource(migrated_database)
    )
    stop = asyncio.Event()
    running = [asyncio.create_task(worker.run(stop)) for worker in (forest, statistics)]
    try:
        await producer.publish(
            Topic.FEATURES,
            spike.to_envelope(producer="feature-generator", trace_id="a" * 32),
            key=spike.host_id,
        )
        outputs = []
        for event_type in ("detector.isolation_forest_scored", "detector.statistical_scored"):

            def matches(record: ConsumerRecordLike, kind: str = event_type) -> bool:
                envelope = deserialize_envelope(record.value)
                return envelope.event_type == kind and envelope.payload.get(
                    "feature_vector_id"
                ) == str(spike.id)

            found = await read_until(
                kafka_settings,
                output_start,
                matches,
            )
            outputs.append(deserialize_envelope(found.value))
            assert found.key == spike.host_id.encode()
        if_result, stat_result = outputs
        assert (
            if_result.payload["anomaly_score"]
            == trained.model.score(spike.to_vector()).anomaly_score
        )
        assert stat_result.payload["statistical_anomaly_score"] == 1
        assert stat_result.payload["insufficient_history"] is False
        history_size = stat_result.payload["history_size"]
        top_features = stat_result.payload["top_features"]
        assert isinstance(history_size, int)
        assert history_size >= 20
        assert isinstance(top_features, list)
        assert "failed_logins_5m" in top_features
        assert if_result.trace_id == stat_result.trace_id == "a" * 32
        assert if_result.event_id != stat_result.event_id
        assert "anomaly_score" not in stat_result.payload
        assert "statistical_anomaly_score" not in if_result.payload
    finally:
        stop.set()
        await asyncio.wait_for(asyncio.gather(*running), timeout=WAIT_SECONDS)
