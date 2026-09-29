"""Independent AE envelopes, observability, worker acknowledgements and failure behavior."""

import asyncio
from unittest.mock import patch

import pytest
from pydantic import SecretStr, ValidationError

from apps.detector.autoencoder import AutoencoderMetrics, AutoencoderRuntime
from apps.detector.pipeline import DetectorPipeline
from apps.detector.settings import AutoencoderServiceSettings
from ml.training.autoencoder import AETrainingResult
from packages.detection.errors import InvalidScoreError
from packages.kafka import KafkaBatchConsumer, Topic, deserialize_envelope
from tests.unit.detection.samples import sample
from tests.unit.detection.test_service import FAST_RETRY, PARTITION, record_of
from tests.unit.kafka.fakes import (
    ConsumerRecord,
    FakeConsumerClient,
    FakeProducerClient,
    fake_producer,
)
from tests.unit.log_capture import JsonLogCapture


async def test_independent_envelope_metrics_logs_and_replay(
    trained_ae: AETrainingResult, json_logs: JsonLogCapture
) -> None:
    metrics = AutoencoderMetrics()
    runtime = AutoencoderRuntime(trained_ae.model, metrics=metrics)
    vector = sample(179, attack=True)
    first = await runtime.detect_async(vector)
    second = await runtime.detect_async(vector)
    assert first.id == second.id
    assert first.anomaly_score == second.anomaly_score
    assert 0 <= first.autoencoder_anomaly_score <= 1
    assert first.reconstruction_error > first.reconstruction_threshold
    assert first.is_anomaly
    assert await runtime.healthy()
    output = first.to_envelope(producer="ae", trace_id="a" * 32)
    assert output.event_type == "detector.autoencoder_scored"
    assert output.payload["anomaly_score"] == output.payload["autoencoder_anomaly_score"]
    assert "statistical_anomaly_score" not in output.payload
    assert (
        metrics.registry.get_sample_value(
            "adis_autoencoder_inferences_total", {"outcome": "scored"}
        )
        == 2
    )
    assert metrics.registry.get_sample_value("adis_autoencoder_reconstruction_error_count") == 2
    logged = json_logs.with_message("autoencoder feature vector scored")[0]
    assert logged["model_type"] == "autoencoder"
    assert logged["model_version"] == runtime.model_version
    assert logged["feature_vector_id"] == str(vector.id)
    assert logged["reconstruction_error"] == first.reconstruction_error
    assert "inference_latency_ms" in logged
    assert "bytes_sent_5m" not in json_logs.text


async def test_worker_routes_invalid_input_and_commits_only_after_outputs(
    trained_ae: AETrainingResult,
) -> None:
    client = FakeConsumerClient(
        batches=[
            {
                PARTITION: [
                    record_of(),
                    ConsumerRecord(*PARTITION, offset=1, value=b"invalid"),
                    record_of(offset=2),
                ]
            }
        ],
        assigned={PARTITION},
    )
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="ae-test")
    client.on_drained = consumer.request_stop
    sent = FakeProducerClient()
    async with fake_producer(sent) as producer:
        pipeline = DetectorPipeline(
            detector=AutoencoderRuntime(trained_ae.model),
            producer=producer,
            producer_name="ae",
            consumer_group="ae-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=AutoencoderMetrics(),
        )
        await consumer.run(pipeline)
    assert client.commits == [{PARTITION: 3}]
    assert [row.topic for row in sent.sent] == [
        "adis.detector.scores",
        "adis.deadletter",
        "adis.detector.scores",
    ]
    first, repeated = [deserialize_envelope(row.value) for row in (sent.sent[0], sent.sent[2])]
    assert first.event_id == repeated.event_id
    assert first.event_type == "detector.autoencoder_scored"
    assert first.trace_id == "a" * 32


async def test_model_failure_never_publishes_fake_zero_or_deadletters_valid_input(
    trained_ae: AETrainingResult,
) -> None:
    client = FakeConsumerClient(batches=[{PARTITION: [record_of()]}], assigned={PARTITION})
    consumer = KafkaBatchConsumer(lambda: client, topics=[Topic.FEATURES], group_id="ae-test")
    sent = FakeProducerClient()
    metrics = AutoencoderMetrics()
    async with fake_producer(sent) as producer:
        pipeline = DetectorPipeline(
            detector=AutoencoderRuntime(trained_ae.model, metrics=metrics),
            producer=producer,
            producer_name="ae",
            consumer_group="ae-test",
            stopping=asyncio.Event(),
            retry_policy=FAST_RETRY,
            publish_timeout_seconds=1,
            metrics=metrics,
        )
        with (
            patch.object(
                trained_ae.model._network, "forward", side_effect=RuntimeError("device error")
            ),
            pytest.raises(InvalidScoreError),
        ):
            await consumer.run(pipeline)
    assert sent.sent == []
    assert client.commits == []
    assert (
        metrics.registry.get_sample_value(
            "adis_autoencoder_inferences_total", {"outcome": "failed"}
        )
        == 1
    )


@pytest.mark.parametrize("group", ["adis-detector", "adis-statistical-detector"])
def test_ae_group_cannot_steal_from_existing_detectors(group: str) -> None:
    with pytest.raises(ValidationError, match="must differ"):
        AutoencoderServiceSettings(
            _env_file=None,
            autoencoder_consumer_group=group,
            supabase_db_url=SecretStr("postgresql://test:fake@localhost/test"),
            supabase_service_role_key=SecretStr("test-key"),
        )
