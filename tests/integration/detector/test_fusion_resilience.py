"""Fusion failure semantics against real PostgreSQL, Kafka and trained registry models.

Covers the pre-Phase-3 completion scenarios that need real services: a new host under
the default configuration (ADIS-P2-001), process crashes on either side of Kafka
publication (outbox recovery), and inputs that can never be scored (ADIS-P2-004).
"""

import asyncio
from datetime import timedelta

import pytest
from sqlalchemy import select

from apps.detector.fusion_service import fusion_service
from apps.detector.settings import FusionServiceSettings
from apps.feature_generator.service import FeatureGeneratorService
from apps.feature_generator.settings import FeatureGeneratorServiceSettings
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.models import AnomalyResultRecord
from packages.database.repositories import SecurityEventRepository
from packages.events.canonical import to_envelope
from packages.features import EventFeatureVector
from packages.features.record import FEATURE_VECTOR_EVENT_TYPE
from packages.fusion.contracts import FusionResult
from packages.fusion.policy import FusionPolicy
from packages.fusion.storage import DatabaseFusionStore
from packages.kafka import (
    DeadLetterHeader,
    KafkaProducer,
    Topic,
    deserialize_envelope,
)
from tests.integration.detector.fusion_support import (
    Crash,
    Process,
    about,
    approved_models,
    committed_past,
    crash_once,
    feature_record,
    final_messages,
    login,
    published_row,
    rows,
    worker_environment,
)
from tests.integration.kafka.helpers import (
    WAIT_SECONDS,
    commit_group_offsets,
    end_offsets,
    read_from,
    read_until,
)
from tests.unit.detection.samples import PLAN, sample
from tests.unit.kafka.fakes import ConsumerRecord

pytestmark = pytest.mark.integration


async def test_a_new_host_is_fused_under_the_default_configuration(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ADIS-P2-001: zero history, default strict policy, no override: nothing stalls."""
    approved = await approved_models(migrated_database)
    worker_environment(monkeypatch, unique_group)
    settings = load_settings(FusionServiceSettings)
    policy = FusionPolicy.from_settings(settings)
    assert (settings.fusion_mode, policy.algorithm) == ("strict", "weighted-mean-v4")
    fusion_group = f"{unique_group}-fusion"
    await commit_group_offsets(
        kafka_settings, fusion_group, await end_offsets(kafka_settings, [Topic.FEATURES])
    )
    await commit_group_offsets(
        kafka_settings,
        f"{unique_group}-features",
        await end_offsets(kafka_settings, [Topic.SECURITY_EVENTS]),
    )
    output_start = await end_offsets(kafka_settings, [Topic.ANOMALIES])
    feature_start = await end_offsets(kafka_settings, [Topic.FEATURES])
    at = PLAN.test_until + timedelta(minutes=1)
    fresh = login("fresh-host", at, "e" * 32)
    mature = login("training-host", at + timedelta(minutes=1), "f" * 32)
    async with migrated_database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([fresh, mature])
    worker = fusion_service(settings, approved.registry, migrated_database)
    generator = FeatureGeneratorService.from_settings(
        load_settings(FeatureGeneratorServiceSettings)
    )
    stop = asyncio.Event()
    tasks = [asyncio.create_task(worker.run(stop)), asyncio.create_task(generator.run(stop))]
    try:
        await producer.publish(
            Topic.SECURITY_EVENTS, to_envelope(fresh, producer="normalizer"), key=fresh.host_id
        )
        fused = deserialize_envelope(
            (
                await read_until(
                    kafka_settings,
                    output_start,
                    about(fresh.event_id, "detector.anomaly_fused"),
                )
            ).value
        )
        fresh_record = await read_until(
            kafka_settings, feature_start, about(fresh.event_id, FEATURE_VECTOR_EVENT_TYPE)
        )
        feature = EventFeatureVector.from_envelope(deserialize_envelope(fresh_record.value))
        expected_if = approved.forest.model.score(feature.to_vector()).anomaly_score
        expected_ae = approved.ae.model.score(feature.to_vector()).anomaly_score
        data = fused.payload
        assert data["feature_vector_id"] == str(feature.id)
        assert (data["if_score"], data["ae_score"], data["stat_score"]) == (
            expected_if,
            expected_ae,
            None,
        )
        assert data["degraded"] is True
        assert data["missing_detectors"] == ["statistical"]
        final = FusionResult.model_validate({k: v for k, v in data.items() if k != "id"})
        assert final.detector_results["statistical"].missing_reason == "insufficient_history"
        assert "STATISTICAL_WARMUP" in final.reason_codes
        assert data["effective_weights"] == {
            "isolation_forest": 0.5,
            "autoencoder": 0.5,
            "statistical": 0.0,
        }
        assert data["final_anomaly_score"] == pytest.approx(0.5 * expected_if + 0.5 * expected_ae)
        assert fused.trace_id == fresh.trace_id
        row = await published_row(migrated_database, fused.event_id)
        assert row.payload == {key: value for key, value in data.items() if key != "id"}
        await committed_past(kafka_settings, fusion_group, fresh_record, tasks)
        assert (
            worker._metrics.registry.get_sample_value("adis_fusion_statistical_warmup_total") == 1
        )

        # The worker is alive and keeps consuming: a mature host is then fully fused.
        await producer.publish(
            Topic.SECURITY_EVENTS, to_envelope(mature, producer="normalizer"), key=mature.host_id
        )
        later = deserialize_envelope(
            (
                await read_until(
                    kafka_settings,
                    output_start,
                    about(mature.event_id, "detector.anomaly_fused"),
                )
            ).value
        )
        assert later.payload["degraded"] is False
        assert later.payload["stat_score"] is not None
        mature_feature = await read_until(
            kafka_settings, feature_start, about(mature.event_id, FEATURE_VECTOR_EVENT_TYPE)
        )
        await published_row(migrated_database, later.event_id)
        await committed_past(kafka_settings, fusion_group, mature_feature, tasks)
        assert not any(task.done() for task in tasks)
        assert await rows(migrated_database) == 2
    finally:
        stop.set()
        finished = await asyncio.wait_for(
            asyncio.gather(*tasks, return_exceptions=True), timeout=WAIT_SECONDS
        )
        for outcome in finished:
            if isinstance(outcome, BaseException):
                raise outcome


async def test_a_crash_after_saving_before_publishing_delivers_the_saved_result_once(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    approved = await approved_models(migrated_database)
    worker_environment(monkeypatch, unique_group)
    vector = approved.history[-1]
    start = await end_offsets(kafka_settings, [Topic.ANOMALIES])
    publish = producer.publish
    monkeypatch.setattr(
        producer,
        "publish",
        crash_once(publish, when=lambda topic, *a, **k: topic == Topic.ANOMALIES),
    )

    with pytest.raises(Crash):
        await Process(approved, migrated_database, producer).handle([feature_record(vector, 0)])

    async with migrated_database.session() as session:
        [saved] = (await session.scalars(select(AnomalyResultRecord))).all()
    assert saved.published_at is None
    assert await final_messages(kafka_settings, start, vector) == []

    restarted = Process(approved, migrated_database, producer)  # redelivered input
    await restarted.handle([feature_record(vector, 0)])

    [message] = await final_messages(kafka_settings, start, vector)
    envelope = deserialize_envelope(message.value)
    row = await published_row(migrated_database, saved.id)
    assert envelope.event_id == saved.id
    assert row.payload == {key: value for key, value in envelope.payload.items() if key != "id"}
    assert await rows(migrated_database) == 1
    assert (
        restarted.metrics.registry.get_sample_value(
            "adis_anomalies_total", {"outcome": "duplicate"}
        )
        == 1
    )  # the redelivered input was not scored again


async def test_a_crash_after_publishing_before_recording_it_republishes_one_identity(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    approved = await approved_models(migrated_database)
    worker_environment(monkeypatch, unique_group)
    vector = approved.history[-1]
    start = await end_offsets(kafka_settings, [Topic.ANOMALIES])
    store = DatabaseFusionStore(migrated_database)
    # The receipts of a batch are committed together after its results are published
    # (Step 2.14); a crash there leaves the published result unrecorded.
    monkeypatch.setattr(store, "mark_published_many", crash_once(store.mark_published_many))

    with pytest.raises(Crash):
        await Process(approved, migrated_database, producer, store=store).handle(
            [feature_record(vector, 0)]
        )

    await Process(approved, migrated_database, producer).handle([feature_record(vector, 0)])

    messages = await final_messages(kafka_settings, start, vector)
    assert len(messages) == 2  # at-least-once delivery ...
    first, second = (deserialize_envelope(message.value) for message in messages)
    assert first == second  # ... of one logical, byte-identical result
    assert messages[0].value == messages[1].value
    await published_row(migrated_database, first.event_id)
    assert await rows(migrated_database) == 1


async def test_inputs_that_can_never_be_scored_are_quarantined_and_the_partition_continues(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ADIS-P2-004: a poison record and a never-committed source do not block others."""
    approved = await approved_models(migrated_database)
    worker_environment(monkeypatch, unique_group)
    valid = approved.history[-1]
    orphan = sample(10_000)  # its source event and vector were never stored
    poison = b'{"not": "an envelope"'
    dead_letter_start = await end_offsets(kafka_settings, [Topic.DEADLETTER])
    start = await end_offsets(kafka_settings, [Topic.ANOMALIES])
    records = [
        ConsumerRecord(topic=Topic.FEATURES.value, partition=0, offset=0, value=poison),
        feature_record(orphan, 1),
        feature_record(valid, 2),
    ]

    process = Process(approved, migrated_database, producer)
    await process.handle(records)

    quarantined = await read_from(
        kafka_settings,
        dead_letter_start,
        lambda record: (
            dict(record.headers).get(DeadLetterHeader.CONSUMER_GROUP.value) == b"adis-fusion-it"
        ),
    )
    # Keyed records: the two may land on different dead-letter partitions.
    by_reason = {
        dict(record.headers)[DeadLetterHeader.ERROR_TYPE.value]: record.value
        for record in quarantined
    }
    assert by_reason == {
        b"DeserializationError": poison,
        b"SourceNotCommittedError": records[1].value,
    }
    for record in quarantined:
        reason = dict(record.headers)[DeadLetterHeader.ERROR_MESSAGE.value].decode()
        assert str(orphan.event_id) not in reason
        assert orphan.host_id not in reason
    assert (
        process.metrics.registry.get_sample_value(
            "adis_fusion_quarantined_total", {"reason": "source_not_committed"}
        )
        == 1
    )
    [message] = await final_messages(kafka_settings, start, valid)
    await published_row(migrated_database, deserialize_envelope(message.value).event_id)
    assert await rows(migrated_database) == 1
