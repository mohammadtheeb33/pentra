"""Persist → publish → record delivery → allow Kafka offset commit, with replay recovery.

Every input is classified explicitly:

- **Invalid input** (undecodable envelope, invalid feature vector): dead-lettered at once.
- **Expected abstention** (statistical warm-up): handled inside fusion; a result exists.
- **Transient dependency failure** (database or broker unavailable, statistical or
  score history unreachable): retried with exponential backoff, jitter and a timeout per attempt, at
  most ``max_transient_attempts`` times per operation, *before* any result is saved.
  When the budget is exhausted the worker stops with the input uncommitted (replayable)
  and exits for its supervisor to restart.
- **Source not yet committed** (a feature published before its transaction committed):
  retried until ``source_commit_timeout_seconds`` elapse, then quarantined.
- **Input-scoped integrity failure** (the input disagrees with stored truth, or its
  host's feature or score history is invalid): quarantined with a value-free reason.
- **System-scoped failure** (a required detector failing in strict mode, storage
  rejecting a valid result, delivery-receipt errors): the worker stops uncommitted.

Quarantine reuses the dead-letter topic: the original record bytes with the reason in
``adis-dlq-*`` headers, so the partition keeps flowing and the input stays replayable.
"""

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from functools import partial
from typing import Literal, TypeVar

from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from packages.database.errors import is_transient_database_error
from packages.features import EventFeatureVector, FeatureVectorError
from packages.fusion.errors import (
    FeatureNotCommittedError,
    FusionPersistenceError,
    ScoreHistoryIntegrityError,
    ScoreHistoryUnavailableError,
    SourceNotCommittedError,
    TransientRetryExhaustedError,
)
from packages.fusion.storage import FusionStore, StoredAnomaly
from packages.kafka import (
    FINAL_ANOMALIES_TOPIC,
    BatchAbortedError,
    ConsumerRecordLike,
    DeadLetterPublisher,
    DeserializationError,
    KafkaProducer,
    MessageContext,
    RetryPolicy,
    deserialize_envelope,
    is_transient_transport_error,
)
from packages.observability import log_context
from packages.statistical.errors import BaselineIntegrityError, BaselineUnavailableError

logger = logging.getLogger(__name__)
T = TypeVar("T")
Dependency = Literal["database", "kafka"]
Stage = Literal["find", "detect", "save", "publish", "mark_published"]
QuarantineReason = Literal[
    "source_not_committed", "input_integrity_failure", "history_integrity_failure"
]

DEFAULT_MAX_TRANSIENT_ATTEMPTS = 30
DEFAULT_SOURCE_COMMIT_TIMEOUT_SECONDS = 300.0
_MAX_BACKOFF_EXPONENT = 32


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
        max_transient_attempts: int = DEFAULT_MAX_TRANSIENT_ATTEMPTS,
        source_commit_timeout_seconds: float = DEFAULT_SOURCE_COMMIT_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if max_transient_attempts < 1 or source_commit_timeout_seconds <= 0:
            raise ValueError("retry budgets must be positive")
        self._detector, self._store, self._producer = detector, store, producer
        self._producer_name, self._group, self._stopping = producer_name, consumer_group, stopping
        self._retry, self._timeout, self._metrics = retry_policy, publish_timeout_seconds, metrics
        self._max_attempts = max_transient_attempts
        self._source_timeout = source_commit_timeout_seconds
        self._clock = clock
        self._dead_letter = DeadLetterPublisher(producer)

    async def __call__(self, records: Sequence[ConsumerRecordLike]) -> None:
        """Return only when each vector has durable acknowledged output, or is quarantined."""
        pending = await self._retry_operation(
            self._store.pending, dependency="database", operation="pending"
        )
        for recovered in pending:
            await self._deliver(recovered)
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
                    dependency="kafka",
                    operation="dead_letter",
                )
                continue
            with log_context(
                trace_id=envelope.trace_id, event_id=vector.event_id, host_id=vector.host_id
            ):
                saved = await self._scored(record, vector, envelope.trace_id)
                if saved is None:
                    continue  # quarantined
                if saved.published:
                    self._metrics.anomalies.labels("duplicate").inc()
                    continue
                await self._deliver(saved)
                elapsed = time.perf_counter() - started
                self._metrics.delivery_latency.observe(elapsed)
                logger.info(
                    "authoritative anomaly delivered",
                    extra={
                        "action": "anomaly_delivered",
                        "anomaly_result_id": str(saved.result.id),
                        "feature_vector_id": str(vector.id),
                        "host_id": vector.host_id,
                        "fusion_version": saved.result.fusion_version,
                        "detection_level": saved.result.detection_level,
                        "degraded": saved.result.degraded,
                        "latency_ms": round(elapsed * 1000, 3),
                    },
                )

    async def _scored(
        self, record: ConsumerRecordLike, vector: EventFeatureVector, trace_id: str
    ) -> StoredAnomaly | None:
        """The committed result for ``vector``, computing it once; ``None`` if quarantined."""
        try:
            saved = await self._timed(
                "find",
                partial(self._store.find, vector, self._detector.model_version),
                dependency="database",
                wait_for_source=True,
            )
        except SourceNotCommittedError as error:
            await self._quarantine(record, vector, error, "source_not_committed")
            return None
        except FusionPersistenceError as error:
            await self._quarantine(record, vector, error, "input_integrity_failure")
            return None
        if saved is not None:
            return saved
        try:
            result = await self._timed(
                "detect", partial(self._detector.detect_async, vector), dependency="database"
            )
        except (BaselineIntegrityError, ScoreHistoryIntegrityError) as error:
            await self._quarantine(record, vector, error, "history_integrity_failure")
            return None
        return await self._timed(
            "save",
            partial(
                self._store.save, vector, result, producer=self._producer_name, trace_id=trace_id
            ),
            dependency="database",
        )

    async def _quarantine(
        self,
        record: ConsumerRecordLike,
        vector: EventFeatureVector,
        error: Exception,
        reason: QuarantineReason,
    ) -> None:
        """Dead-letter an input that can never be scored, with a value-free reason."""
        await self._retry_operation(
            partial(
                self._dead_letter.publish,
                MessageContext.from_record(record),
                record.value,
                error,
                attempts=1,
                consumer_group=self._group,
            ),
            dependency="kafka",
            operation="quarantine",
        )
        self._metrics.quarantined.labels(reason).inc()
        logger.error(
            "fusion input quarantined; it can never be scored",
            extra={
                "action": "fusion_input_quarantined",
                "reason": reason,
                "error_type": type(error).__name__,
                "feature_vector_id": str(vector.id),
                "host_id": vector.host_id,
            },
        )

    async def _deliver(self, saved: StoredAnomaly) -> None:
        await self._timed(
            "publish",
            partial(
                self._producer.publish,
                FINAL_ANOMALIES_TOPIC,
                saved.envelope,
                key=saved.result.host_id,
            ),
            dependency="kafka",
        )
        await self._timed(
            "mark_published",
            partial(self._store.mark_published, saved.result.id),
            dependency="database",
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

    async def _timed(
        self,
        stage: Stage,
        call: Callable[[], Awaitable[T]],
        *,
        dependency: Dependency,
        wait_for_source: bool = False,
    ) -> T:
        """:meth:`_retry_operation` under the stage's latency histogram (retries included)."""
        before = time.perf_counter()
        try:
            return await self._retry_operation(
                call, dependency=dependency, operation=stage, wait_for_source=wait_for_source
            )
        finally:
            self._metrics.stages.labels(stage).observe(time.perf_counter() - before)

    @staticmethod
    def _transient(error: Exception, dependency: Dependency) -> bool:
        if dependency == "kafka":
            return is_transient_transport_error(error)
        return is_transient_database_error(error) or isinstance(
            error, BaselineUnavailableError | ScoreHistoryUnavailableError | OSError | TimeoutError
        )

    async def _retry_operation(
        self,
        call: Callable[[], Awaitable[T]],
        *,
        dependency: Dependency,
        operation: str,
        wait_for_source: bool = False,
    ) -> T:
        """Run ``call`` with bounded retries of transient failures; raise everything else.

        Transient failures back off exponentially with jitter, each attempt bounded by
        the operation timeout, and stop after ``max_transient_attempts`` with
        ``TransientRetryExhaustedError`` (the input stays uncommitted). With
        ``wait_for_source``, an uncommitted source is awaited until the source commit
        timeout, then reported as ``SourceNotCommittedError``. A stop request aborts the
        batch uncommitted.
        """
        attempts = 0
        waiting_since: float | None = None
        while not self._stopping.is_set():
            try:
                async with asyncio.timeout(self._timeout):
                    return await call()
            except Exception as error:
                if wait_for_source and isinstance(error, FeatureNotCommittedError):
                    now = self._clock()
                    waiting_since = now if waiting_since is None else waiting_since
                    if now - waiting_since >= self._source_timeout:
                        raise SourceNotCommittedError(
                            "source event or feature vector not committed within "
                            f"{self._source_timeout:g} s"
                        ) from None
                elif not self._transient(error, dependency):
                    raise
                attempts += 1
                if not isinstance(error, FeatureNotCommittedError) and (
                    attempts >= self._max_attempts
                ):
                    self._metrics.retry_exhausted.labels(dependency).inc()
                    logger.error(
                        "fusion dependency unavailable beyond the retry budget; stopping with "
                        "the input uncommitted",
                        extra={
                            "action": "fusion_retry_exhausted",
                            "dependency": dependency,
                            "operation": operation,
                            "attempt": attempts,
                            "error_type": type(error).__name__,
                        },
                    )
                    raise TransientRetryExhaustedError(
                        f"{dependency} unavailable for {attempts} attempts during {operation}"
                    ) from None
                (
                    self._metrics.database_retries
                    if dependency == "database"
                    else self._metrics.retries
                ).inc()
                delay = self._retry.backoff_seconds(min(attempts, _MAX_BACKOFF_EXPONENT))
                logger.warning(
                    "fusion dependency unavailable; retrying",
                    extra={
                        "action": "fusion_delivery_retry",
                        "dependency": dependency,
                        "operation": operation,
                        "attempt": attempts,
                        "error_type": type(error).__name__,
                        "retry_in_ms": round(delay * 1000),
                    },
                )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._stopping.wait(), timeout=delay)
        raise BatchAbortedError("fusion stopping with input offsets uncommitted")
