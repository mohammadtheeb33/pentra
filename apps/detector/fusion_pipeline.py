"""Persist → publish → record delivery → allow Kafka offset commit, with replay recovery."""

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from functools import partial
from typing import TypeVar

from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from packages.database.errors import is_transient_database_error
from packages.features import EventFeatureVector, FeatureVectorError
from packages.fusion.errors import FeatureNotCommittedError
from packages.fusion.storage import FusionStore, StoredAnomaly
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
)
from packages.observability import log_context

logger = logging.getLogger(__name__)
T = TypeVar("T")


class FusionPipeline:
    """Final results survive process crashes and are never recomputed during delivery retries."""

    def __init__(
        self,
        *,
        detector: FusionRuntime,
        store: FusionStore,
        producer: KafkaProducer,
        producer_name: str,
        consumer_group: str,
        stopping: asyncio.Event,
        retry_policy: RetryPolicy,
        publish_timeout_seconds: float,
        metrics: FusionMetrics,
    ) -> None:
        self._detector, self._store, self._producer = detector, store, producer
        self._producer_name, self._group, self._stopping = producer_name, consumer_group, stopping
        self._retry, self._timeout, self._metrics = retry_policy, publish_timeout_seconds, metrics
        self._dead_letter = DeadLetterPublisher(producer)

    async def __call__(self, records: Sequence[ConsumerRecordLike]) -> None:
        """Return only when each vector has durable acknowledged output or invalid-input DLQ."""
        for pending in await self._retry_operation(self._store.pending, database=True):
            await self._deliver(pending)
        for record in records:
            started = time.perf_counter()
            try:
                envelope = deserialize_envelope(record.value)
                vector = EventFeatureVector.from_envelope(envelope)
            except (DeserializationError, FeatureVectorError) as error:
                self._metrics.invalid.inc()
                await self._retry_operation(
                    partial(
                        self._dead_letter.publish,
                        MessageContext.from_record(record),
                        record.value,
                        error,
                        attempts=1,
                        consumer_group=self._group,
                    ),
                    database=False,
                )
                continue
            with log_context(
                trace_id=envelope.trace_id, event_id=vector.event_id, host_id=vector.host_id
            ):
                saved = await self._retry_operation(
                    partial(self._store.find, vector, self._detector.model_version), database=True
                )
                if saved is None:
                    result = await self._detector.detect_async(vector)
                    saved = await self._retry_operation(
                        partial(
                            self._store.save,
                            vector,
                            result,
                            producer=self._producer_name,
                            trace_id=envelope.trace_id,
                        ),
                        database=True,
                    )
                if saved.published:
                    self._metrics.anomalies.labels("duplicate").inc()
                    continue
                await self._deliver(saved)
                self._metrics.delivery_latency.observe(time.perf_counter() - started)
                logger.info(
                    "authoritative anomaly delivered",
                    extra={
                        "action": "anomaly_delivered",
                        "anomaly_result_id": str(saved.result.id),
                        "feature_vector_id": str(vector.id),
                        "host_id": vector.host_id,
                        "fusion_version": saved.result.fusion_version,
                        "degraded": saved.result.degraded,
                    },
                )

    async def _deliver(self, saved: StoredAnomaly) -> None:
        await self._retry_operation(
            partial(
                self._producer.publish, Topic.ANOMALIES, saved.envelope, key=saved.result.host_id
            ),
            database=False,
        )
        await self._retry_operation(
            partial(self._store.mark_published, saved.result.id), database=True
        )
        self._metrics.anomalies.labels("degraded" if saved.result.degraded else "complete").inc()
        logger.info(
            "saved anomaly publication acknowledged",
            extra={
                "action": "anomaly_publication_acknowledged",
                "trace_id": saved.envelope.trace_id,
                "event_id": str(saved.result.event_id),
                "host_id": saved.result.host_id,
                "feature_vector_id": str(saved.result.feature_vector_id),
                "anomaly_result_id": str(saved.result.id),
                "fusion_version": saved.result.fusion_version,
            },
        )

    async def _retry_operation(self, operation: Callable[[], Awaitable[T]], *, database: bool) -> T:
        failures = 0
        while not self._stopping.is_set():
            try:
                async with asyncio.timeout(self._timeout):
                    return await operation()
            except Exception as error:
                transient = (
                    (
                        is_transient_database_error(error)
                        or isinstance(error, FeatureNotCommittedError | OSError | TimeoutError)
                    )
                    if database
                    else is_transient_transport_error(error)
                )
                if not transient:
                    raise
                failures += 1
                (self._metrics.database_retries if database else self._metrics.retries).inc()
                logger.warning(
                    "fusion durable delivery unavailable; retrying",
                    extra={
                        "action": "fusion_delivery_retry",
                        "dependency": "database" if database else "kafka",
                        "error_type": type(error).__name__,
                    },
                )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(
                        self._stopping.wait(),
                        timeout=self._retry.backoff_seconds(min(failures, 32)),
                    )
        raise BatchAbortedError("fusion stopping with input offsets uncommitted")
