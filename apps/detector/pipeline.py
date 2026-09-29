"""Feature envelopes to model scores, with strict validation and durable Kafka publication."""

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from functools import partial
from typing import Final, Literal

from apps.detector.interfaces import DetectorOutput, DetectorRuntime
from apps.detector.metrics import DetectorMetrics
from packages.detection.errors import InvalidFeatureError
from packages.features import EventFeatureVector, FeatureVectorError
from packages.kafka import (
    DETECTOR_SCORES_TOPIC,
    BatchAbortedError,
    ConsumerRecordLike,
    DeadLetterPublisher,
    DeserializationError,
    KafkaProducer,
    MessageContext,
    RetryPolicy,
    deserialize_envelope,
    is_transient_transport_error,
    trace_id_from_headers,
)
from packages.observability import log_context
from packages.statistical.errors import (
    BaselineIntegrityError,
    BaselineSourceNotCommittedError,
    BaselineUnavailableError,
)

logger = logging.getLogger(__name__)

DEFAULT_SOURCE_COMMIT_TIMEOUT_SECONDS: Final = 300.0
QuarantineReason = Literal["source_not_committed", "history_integrity_failure"]


class DetectorPipeline:
    """One batch handler; offsets advance only after score or dead-letter acknowledgement.

    Invalid feature input is dead-lettered. Inputs that can never be scored (a vector
    that stays invisible in the database beyond ``source_commit_timeout_seconds``, or
    whose host history provenance is invalid) are quarantined to the dead-letter topic
    with a value-free reason, so one bad record cannot block its partition. Model failures
    stop the worker with the batch uncommitted. Database and broker outages retry until
    recovery or a shutdown request. Replays keep deterministic score ids, but individual
    inference timestamps can vary.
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
        source_commit_timeout_seconds: float = DEFAULT_SOURCE_COMMIT_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if source_commit_timeout_seconds <= 0:
            raise ValueError("source_commit_timeout_seconds must be positive")
        self._source_timeout = source_commit_timeout_seconds
        self._clock = clock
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
                    try:
                        result = await self._infer(vector)
                    except BaselineSourceNotCommittedError as unscorable:
                        await self._quarantine(record, vector, unscorable, "source_not_committed")
                        continue
                    except BaselineIntegrityError as unscorable:
                        await self._quarantine(
                            record, vector, unscorable, "history_integrity_failure"
                        )
                        continue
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
                partial(self._producer.publish, DETECTOR_SCORES_TOPIC, output, key=result.host_id)
            )

    async def _quarantine(
        self,
        record: ConsumerRecordLike,
        vector: EventFeatureVector,
        error: Exception,
        reason: QuarantineReason,
    ) -> None:
        """Dead-letter an input that can never be scored; the partition keeps flowing."""
        context = MessageContext.from_record(record)

        async def reject() -> object:
            return await self._dead_letter.publish(
                context, record.value, error, attempts=1, consumer_group=self._group
            )

        await self._publish(reject)
        self._metrics.quarantined.labels(reason).inc()
        logger.error(
            "detector input quarantined; it can never be scored",
            extra={
                "action": "detector_input_quarantined",
                "reason": reason,
                "error_type": type(error).__name__,
                "feature_vector_id": str(vector.id),
                "host_id": vector.host_id,
            },
        )

    async def _infer(self, vector: EventFeatureVector) -> DetectorOutput:
        """Retry unavailable history; give up on a source that never becomes visible.

        Raises:
            BaselineSourceNotCommittedError: The vector stayed invisible in the database
                for ``source_commit_timeout_seconds``.
            BaselineIntegrityError: The host's history cannot produce a valid baseline.
        """
        failures = 0
        waiting_since: float | None = None
        while not self._stopping.is_set():
            try:
                return await self._detector.detect_async(vector)
            except BaselineUnavailableError as error:
                if isinstance(error, BaselineSourceNotCommittedError):
                    now = self._clock()
                    waiting_since = now if waiting_since is None else waiting_since
                    if now - waiting_since >= self._source_timeout:
                        raise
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
