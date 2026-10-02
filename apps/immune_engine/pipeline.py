"""Kafka batch handler: adis.anomalies → immune processing, at least once, never stalled.

Every record is classified explicitly:

- **Refused at intake** (undecodable, component detector score, wrong event type or
  version, invalid result, inconsistent identity): dead-lettered at once with a
  value-free reason, so the partition keeps flowing.
- **Quarantined** (valid event whose stored result is missing or disagrees):
  dead-lettered with the reason in the ``adis-dlq-*`` headers, replayable.
- **Transient dependency failure** (the database or, while dead-lettering, the broker):
  retried with exponential backoff, jitter and a timeout per attempt, at most
  ``IMMUNE_MAX_TRANSIENT_ATTEMPTS`` times. When exhausted, the worker stops with the
  batch uncommitted and its supervisor restarts it. Nothing is lost, and replays are
  idempotent.

The consumer commits offsets only after this handler returns. By then every record of
the batch is either committed to the database (threat relation and decisions) or
dead-lettered.
"""

import asyncio
import contextlib
import logging
import time
from collections.abc import Awaitable, Callable, Sequence
from functools import partial
from typing import Literal, TypeVar

from apps.immune_engine.metrics import ImmuneMetrics
from apps.immune_engine.processor import (
    AnomalyMismatchError,
    AnomalyNotStoredError,
    ImmuneProcessor,
    Outcome,
)
from packages.database.errors import is_transient_database_error
from packages.immune.intake import FinalAnomaly, RejectedAnomalyError, parse_final_anomaly
from packages.kafka import (
    BatchAbortedError,
    ConsumerRecordLike,
    DeadLetterPublisher,
    KafkaProducer,
    MessageContext,
    RetryPolicy,
    is_transient_transport_error,
)
from packages.observability import log_context

logger = logging.getLogger(__name__)
T = TypeVar("T")
Dependency = Literal["database", "kafka"]
_MAX_BACKOFF_EXPONENT = 32


class ImmuneRetryExhaustedError(RuntimeError):
    """A dependency stayed unavailable beyond the retry budget; the batch is uncommitted."""


class ImmunePipeline:
    """Processes a batch of ``adis.anomalies`` records; see the module documentation."""

    def __init__(
        self,
        *,
        processor: ImmuneProcessor,
        producer: KafkaProducer,
        consumer_group: str,
        stopping: asyncio.Event,
        retry_policy: RetryPolicy,
        metrics: ImmuneMetrics,
        max_transient_attempts: int,
        operation_timeout_seconds: float,
    ) -> None:
        if max_transient_attempts < 1 or operation_timeout_seconds <= 0:
            raise ValueError("retry budgets must be positive")
        self._processor = processor
        self._group = consumer_group
        self._stopping = stopping
        self._retry = retry_policy
        self._metrics = metrics
        self._max_attempts = max_transient_attempts
        self._timeout = operation_timeout_seconds
        self._dead_letter = DeadLetterPublisher(producer)

    async def __call__(self, records: Sequence[ConsumerRecordLike]) -> None:
        """Return once every record is committed to the database or dead-lettered."""
        for record in records:
            started = time.perf_counter()
            try:
                anomaly = parse_final_anomaly(record.value)
            except RejectedAnomalyError as error:
                self._metrics.anomalies.labels("rejected").inc()
                self._metrics.rejected.labels(error.reason).inc()
                logger.warning(
                    "record refused at the Phase 3 intake",
                    extra={"action": "immune_input_rejected", "reason": error.reason},
                )
                await self._to_dead_letter(record, error)
                continue
            result = anomaly.result
            with log_context(
                trace_id=anomaly.trace_id, event_id=result.event_id, host_id=result.host_id
            ):
                try:
                    outcome = await self._retry_operation(
                        partial(self._processor.process, anomaly),
                        dependency="database",
                        operation="process",
                    )
                except (AnomalyNotStoredError, AnomalyMismatchError) as error:
                    await self._quarantine(record, anomaly, error)
                    continue
                self._observe(anomaly, outcome, time.perf_counter() - started)

    def _observe(self, anomaly: FinalAnomaly, outcome: Outcome, elapsed: float) -> None:
        metrics = self._metrics
        metrics.anomalies.labels("duplicate" if outcome.duplicate else "processed").inc()
        metrics.latency.observe(elapsed)
        if not outcome.duplicate:
            metrics.threats.labels(outcome.relation or "below_threshold").inc()
        if outcome.rule_created:
            metrics.decisions.labels("rule", outcome.rule_decision).inc()
        if outcome.eligibility_created:
            verdict = (
                "eligible"
                if outcome.execution_eligible
                else "blocked"
                if outcome.execution_blockers
                else "passive"
            )
            metrics.eligibility.labels(verdict).inc()
            for blocker in outcome.execution_blockers:
                metrics.blockers.labels(blocker).inc()
        if outcome.dqn_created and outcome.dqn_decision is not None:
            metrics.decisions.labels("dqn", outcome.dqn_decision).inc()
            for violation in outcome.gate_violations:
                metrics.gate_violations.labels(violation).inc()
        if outcome.dqn_skipped is not None:
            metrics.dqn_skipped.labels(outcome.dqn_skipped).inc()
        if outcome.rule_created:
            for code in outcome.memory_reason_codes:
                metrics.memory_policy_influence.labels(code).inc()
        logger.info(
            "final anomaly assessed",
            extra={
                "action": "immune_anomaly_assessed",
                "anomaly_result_id": str(outcome.anomaly_result_id),
                "feature_vector_id": str(anomaly.result.feature_vector_id),
                "host_id": outcome.host_id,
                "threat_id": None if outcome.threat_id is None else str(outcome.threat_id),
                "threat_relation": outcome.relation,
                "policy_type": "rule",
                "decision": outcome.rule_decision,
                "execution_eligible": outcome.execution_eligible,
                "execution_blockers": list(outcome.execution_blockers),
                "dqn_decision": outcome.dqn_decision,
                "gate_violations": list(outcome.gate_violations),
                "memory_status": outcome.memory_status,
                "memory_recognition": outcome.memory_recognition,
                "memory_fingerprint": outcome.memory_fingerprint,
                "memory_revision": outcome.memory_revision,
                "memory_reason_codes": list(outcome.memory_reason_codes),
                "duplicate": outcome.duplicate,
                "latency_ms": round(elapsed * 1000, 3),
            },
        )

    async def _quarantine(
        self, record: ConsumerRecordLike, anomaly: FinalAnomaly, error: Exception
    ) -> None:
        reason = "not_stored" if isinstance(error, AnomalyNotStoredError) else "mismatch"
        self._metrics.anomalies.labels("quarantined").inc()
        self._metrics.quarantined.labels(reason).inc()
        logger.error(
            "final anomaly quarantined: its stored result is missing or disagrees",
            extra={
                "action": "immune_input_quarantined",
                "reason": reason,
                "anomaly_result_id": str(anomaly.id),
            },
        )
        await self._to_dead_letter(record, error)

    async def _to_dead_letter(self, record: ConsumerRecordLike, error: Exception) -> None:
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

    def _transient(self, error: Exception, dependency: Dependency) -> bool:
        if dependency == "kafka":
            return is_transient_transport_error(error)
        return is_transient_database_error(error) or isinstance(error, OSError | TimeoutError)

    async def _retry_operation(
        self, call: Callable[[], Awaitable[T]], *, dependency: Dependency, operation: str
    ) -> T:
        """Run ``call``, retrying transient failures within the budget; raise the rest."""
        attempts = 0
        while not self._stopping.is_set():
            try:
                async with asyncio.timeout(self._timeout):
                    return await call()
            except Exception as error:
                if not self._transient(error, dependency):
                    raise
                attempts += 1
                if attempts >= self._max_attempts:
                    self._metrics.retry_exhausted.labels(dependency).inc()
                    logger.error(
                        "immune dependency unavailable beyond the retry budget; stopping with "
                        "the batch uncommitted",
                        extra={
                            "action": "immune_retry_exhausted",
                            "dependency": dependency,
                            "operation": operation,
                            "attempt": attempts,
                            "error_type": type(error).__name__,
                        },
                    )
                    raise ImmuneRetryExhaustedError(
                        f"{dependency} unavailable for {attempts} attempts during {operation}"
                    ) from None
                (
                    self._metrics.database_retries
                    if dependency == "database"
                    else self._metrics.kafka_retries
                ).inc()
                delay = self._retry.backoff_seconds(min(attempts, _MAX_BACKOFF_EXPONENT))
                logger.warning(
                    "immune dependency unavailable; retrying",
                    extra={
                        "action": "immune_retry",
                        "dependency": dependency,
                        "operation": operation,
                        "attempt": attempts,
                        "error_type": type(error).__name__,
                        "retry_in_ms": round(delay * 1000),
                    },
                )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(self._stopping.wait(), timeout=delay)
        raise BatchAbortedError("immune engine stopping with the batch uncommitted")
