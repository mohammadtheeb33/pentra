"""Feature envelopes to model scores, with strict validation and durable Kafka publication."""

import asyncio
import contextlib
import logging
from collections.abc import Awaitable, Callable, Sequence
from functools import partial

from apps.detector.interfaces import DetectorOutput, DetectorRuntime
from apps.detector.metrics import DetectorMetrics
from packages.detection.errors import InvalidFeatureError
from packages.features import EventFeatureVector, FeatureVectorError
from packages.kafka import (
    BatchAbortedError,
    ConsumerRecordLike,
    DeadLetterPublisher,
    DeserializationError,
    KafkaProducer,
    MessageContext,
    RetryPolicy,
    Topic,
    deserialize_envelope,
    is_transient_transport_error,
    trace_id_from_headers,
)
from packages.observability import log_context
from packages.statistical.errors import BaselineUnavailableError

logger = logging.getLogger(__name__)


class DetectorPipeline:
    """One batch handler; offsets advance only after score or dead-letter acknowledgement.

    Invalid feature input is dead-lettered. Model failures stop the worker with the
    batch uncommitted. Broker outages retry until recovery or a shutdown request.
    Replays keep deterministic score ids, but individual inference timestamps can vary.
    """

    def __init__(
        self,
        *,
        detector: DetectorRuntime,
        producer: KafkaProducer,
        producer_name: str,
        consumer_group: str,
        stopping: asyncio.Event,
        retry_policy: RetryPolicy,
        publish_timeout_seconds: float,
        metrics: DetectorMetrics,
    ) -> None:
        self._detector = detector
        self._producer = producer
        self._producer_name = producer_name
        self._group = consumer_group
        self._stopping = stopping
        self._retry_policy = retry_policy
        self._timeout = publish_timeout_seconds
        self._metrics = metrics
        self._dead_letter = DeadLetterPublisher(producer)

    async def __call__(self, records: Sequence[ConsumerRecordLike]) -> None:
        """Score only validated feature vectors, preserving trace and host routing."""
        for record in records:
            trace = trace_id_from_headers(record.headers)
            try:
                envelope = deserialize_envelope(record.value)
                trace = envelope.trace_id
                vector = EventFeatureVector.from_envelope(envelope)
                with log_context(trace_id=trace, event_id=vector.event_id, host_id=vector.host_id):
                    result = await self._infer(vector)
            except (DeserializationError, FeatureVectorError, InvalidFeatureError) as error:
                self._metrics.invalid.inc()
                context = MessageContext.from_record(record)

                # Keep the exception alive in the callable beyond the except block's local cleanup.
                async def reject(
                    context: MessageContext = context,
                    value: bytes | None = record.value,
                    error: Exception = error,
                ) -> object:
                    return await self._dead_letter.publish(
                        context, value, error, attempts=1, consumer_group=self._group
                    )

                with log_context(trace_id=trace):
                    await self._publish(reject)
                    logger.warning(
                        "invalid feature record dead-lettered",
                        extra={
                            "action": "detector_record_dead_lettered",
                            "error_type": type(error).__name__,
                        },
                    )
                continue
            output = result.to_envelope(producer=self._producer_name, trace_id=envelope.trace_id)
            await self._publish(
                partial(self._producer.publish, Topic.ANOMALIES, output, key=result.host_id)
            )

    async def _infer(self, vector: EventFeatureVector) -> DetectorOutput:
        failures = 0
        while not self._stopping.is_set():
            try:
                return await self._detector.detect_async(vector)
            except BaselineUnavailableError:
                failures += 1
                self._metrics.history_retries.inc()
                logger.warning(
                    "statistical baseline unavailable; retrying",
                    extra={
                        "action": "detector_statistical_history_retry",
                        "detector": "statistical",
                        "feature_vector_id": str(vector.id),
                        "host_id": vector.host_id,
                    },
                )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(
                        self._stopping.wait(),
                        timeout=self._retry_policy.backoff_seconds(min(failures, 32)),
                    )
        raise BatchAbortedError("detector stopping before inference; batch remains uncommitted")

    async def _publish(self, operation: Callable[[], Awaitable[object]]) -> None:
        failures = 0
        while not self._stopping.is_set():
            try:
                async with asyncio.timeout(self._timeout):
                    await operation()
                return
            except Exception as error:
                if not is_transient_transport_error(error):
                    raise
                failures += 1
                self._metrics.retries.inc()
                delay = self._retry_policy.backoff_seconds(min(failures, 32))
                logger.warning(
                    "detector publish unavailable; retrying",
                    extra={
                        "action": "detector_publish_retry",
                        "error_type": type(error).__name__,
                        "retry_in_ms": round(delay * 1000),
                    },
                )
                try:
                    await asyncio.wait_for(self._stopping.wait(), timeout=delay)
                except TimeoutError:
                    continue
        raise BatchAbortedError("detector stopping with an uncommitted batch")
