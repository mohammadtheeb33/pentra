"""The immune worker's lifecycle: shadow-DQN loading, Kafka, memory learning, readiness.

The rule policy is always available. A shadow DQN is loaded once at startup, only when
configured, from the model registry's *active* ``dqn`` version. If it is unavailable,
invalid or incompatible, the worker logs it, exposes ``adis_immune_dqn_available 0``
and runs rule-only. The DQN is never loaded per event.

With ``IMMUNE_MEMORY_ENABLED``, the immune memory learner runs beside the consumer every
``IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS`` (``0``: never in the worker). A learning cycle
that fails is logged and retried at the next interval with backoff; it never stops the
consumer, which keeps recording decisions.
"""

import asyncio
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Self

from aiokafka.errors import KafkaError

from apps.immune_engine.learning import MemoryLearner
from apps.immune_engine.memory import MemoryLookup, MemoryStore, cache_from_settings
from apps.immune_engine.metrics import ImmuneMetrics
from apps.immune_engine.pipeline import ImmunePipeline
from apps.immune_engine.processor import ImmuneProcessor, LoadedDQN
from apps.immune_engine.settings import ImmuneServiceSettings
from packages.config import RedisSettings
from packages.database import Database
from packages.database.errors import is_transient_database_error
from packages.dqn.artifacts import deserialize_policy
from packages.dqn.errors import DQNError
from packages.immune_memory import RecognitionPolicy
from packages.kafka import FINAL_ANOMALIES_TOPIC, KafkaBatchConsumer, KafkaProducer, RetryPolicy
from packages.model_registry.errors import RegistryError
from packages.model_registry.service import ModelRegistry
from packages.observability.health_server import HealthServer, HttpResult
from packages.observability.metrics import METRICS_CONTENT_TYPE, render
from packages.response import ResponsePolicy

logger = logging.getLogger(__name__)

DQNLoader = Callable[[], Awaitable[LoadedDQN]]
_MAX_LEARNING_BACKOFF_SECONDS = 600.0


def registry_dqn_loader(
    registry: ModelRegistry, *, model_name: str, expected_version: str | None
) -> DQNLoader:
    """Load the registry's active DQN (optionally pinned to a version), validated."""

    async def load() -> LoadedDQN:
        resolved = await registry.resolve_active_artifact(
            "dqn", model_name=model_name, expected_version=expected_version
        )
        policy = await asyncio.to_thread(
            deserialize_policy, resolved.data, expected_version=resolved.entry.version
        )
        return LoadedDQN(policy=policy, registry_version_id=resolved.entry.id)

    return load


class ImmuneService:
    """Own one immune pipeline; restart to change policies or the shadow DQN."""

    def __init__(
        self,
        *,
        settings: ImmuneServiceSettings,
        database: Database,
        consumer: KafkaBatchConsumer,
        producer: KafkaProducer,
        metrics: ImmuneMetrics | None = None,
        dqn_loader: DQNLoader | None = None,
        memory: MemoryStore | None = None,
    ) -> None:
        self._settings = settings
        self._database = database
        self._consumer = consumer
        self._producer = producer
        self._metrics = metrics or ImmuneMetrics()
        self._dqn_loader = dqn_loader
        self._memory = memory
        self._learner = (
            None
            if memory is None
            else MemoryLearner(memory, settings=settings, metrics=self._metrics)
        )
        self._lookup = (
            None
            if memory is None
            else MemoryLookup(
                memory, policy=RecognitionPolicy.from_settings(settings), metrics=self._metrics
            )
        )
        self._policy = ResponsePolicy.from_settings(settings)
        self._processor: ImmuneProcessor | None = None
        self._stopping = asyncio.Event()
        self._running = False
        self._retry = RetryPolicy(
            max_attempts=1,
            initial_backoff_seconds=settings.kafka_retry_initial_backoff_ms / 1000,
            max_backoff_seconds=settings.kafka_retry_max_backoff_ms / 1000,
        )
        routes = {"/health": self._health, "/ready": self._ready}
        if settings.prometheus_enabled:
            routes["/metrics"] = self._metrics_page
        self.health = (
            HealthServer(
                host=settings.immune_health_host,
                port=settings.immune_health_port,
                routes=routes,
            )
            if settings.immune_health_port
            else None
        )

    @classmethod
    def from_settings(
        cls,
        settings: ImmuneServiceSettings,
        database: Database,
        *,
        dqn_loader: DQNLoader | None = None,
        redis_settings: RedisSettings | None = None,
    ) -> Self:
        """Wire Kafka and immune memory from the settings, without connecting.

        Raises:
            ValueError: The memory cache is enabled without Redis settings.
        """
        metrics = ImmuneMetrics()
        memory = (
            MemoryStore(
                database,
                cache=cache_from_settings(settings, redis_settings),
                metrics=metrics,
                retry_seconds=settings.immune_memory_cache_retry_seconds,
            )
            if settings.immune_memory_enabled
            else None
        )
        return cls(
            settings=settings,
            database=database,
            dqn_loader=dqn_loader,
            metrics=metrics,
            memory=memory,
            producer=KafkaProducer.from_settings(settings, client_id=settings.app_name),
            consumer=KafkaBatchConsumer.from_settings(
                settings,
                topics=(FINAL_ANOMALIES_TOPIC,),
                group_id=settings.immune_consumer_group,
                client_id=settings.app_name,
                poll_timeout_ms=settings.immune_poll_timeout_ms,
                max_records=settings.immune_batch_max_records,
            ),
        )

    @property
    def metrics(self) -> ImmuneMetrics:
        """The worker's metrics."""
        return self._metrics

    @property
    def processor(self) -> ImmuneProcessor | None:
        """The processor, once started."""
        return self._processor

    @property
    def learner(self) -> MemoryLearner | None:
        """The immune memory learner (``None`` with memory disabled)."""
        return self._learner

    async def _learn_forever(self) -> None:
        """Run learning cycles until stopped; failures are logged and retried later."""
        if self._learner is None:
            return
        interval = self._settings.immune_memory_learn_interval_seconds
        failures = 0
        while not self._stopping.is_set():
            delay = interval
            try:
                summary = await self._learner.run_once()
            except Exception as error:
                failures += 1
                transient = is_transient_database_error(error) or isinstance(
                    error, OSError | TimeoutError
                )
                self._metrics.memory_learning_errors.labels(type(error).__name__).inc()
                log = logger.warning if transient else logger.error
                log(
                    "immune memory learning cycle failed; retrying later",
                    extra={
                        "action": "memory_learning_cycle_failed",
                        "error_type": type(error).__name__,
                        "attempt": failures,
                    },
                )
                delay = min(_MAX_LEARNING_BACKOFF_SECONDS, interval * 2 ** min(failures, 6))
            else:
                failures = 0
                if summary.did_work:
                    logger.info(
                        "immune memory learning cycle",
                        extra={"action": "memory_learning_cycle", **summary.to_json()},
                    )
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._stopping.wait(), timeout=delay)

    async def _load_dqn(self) -> LoadedDQN | None:
        if self._dqn_loader is None:
            self._metrics.dqn_available.set(0)
            return None
        try:
            loaded = await self._dqn_loader()
        except (RegistryError, DQNError, OSError, TimeoutError) as error:
            self._metrics.dqn_available.set(0)
            logger.warning(
                "shadow DQN unavailable; recommending with the rule policy only",
                extra={"action": "immune_dqn_unavailable", "error_type": type(error).__name__},
            )
            return None
        self._metrics.dqn_available.set(1)
        logger.info(
            "shadow DQN loaded",
            extra={
                "action": "immune_dqn_loaded",
                "policy_type": "dqn",
                "dqn_model_version": loaded.policy.metadata.model_version,
                "policy_version": loaded.policy.policy_version,
            },
        )
        return loaded

    async def run(self, stop: asyncio.Event) -> None:
        """Run until stopped or an unrecoverable error occurs, closing owned resources."""
        if self._running:
            raise RuntimeError("immune service is already running")
        self._running = True
        self._stopping.clear()
        consuming: asyncio.Task[None] | None = None
        stopped: asyncio.Task[bool] | None = None
        learning: asyncio.Task[None] | None = None
        try:
            if stop.is_set():
                return
            if self.health is not None:
                await self.health.start()
            self._processor = ImmuneProcessor(
                self._database,
                settings=self._settings,
                policy=self._policy,
                dqn=await self._load_dqn(),
                memory=self._lookup,
            )
            logger.info(
                "immune engine starting",
                extra={
                    "action": "immune_engine_started",
                    "policy_type": "rule",
                    "policy_version": self._policy.version,
                },
            )
            if not await self._connect(stop):
                return
            pipeline = ImmunePipeline(
                processor=self._processor,
                producer=self._producer,
                consumer_group=self._settings.immune_consumer_group,
                stopping=self._stopping,
                retry_policy=self._retry,
                metrics=self._metrics,
                max_transient_attempts=self._settings.immune_max_transient_attempts,
                operation_timeout_seconds=self._settings.immune_operation_timeout_seconds,
            )
            consuming = asyncio.create_task(self._consumer.run(pipeline))
            stopped = asyncio.create_task(stop.wait())
            if self._learner is not None and self._settings.immune_memory_learn_interval_seconds:
                learning = asyncio.create_task(self._learn_forever())
            await asyncio.wait({consuming, stopped}, return_when=asyncio.FIRST_COMPLETED)
            if not consuming.done():
                self._stopping.set()
                self._consumer.request_stop()
            await consuming
        finally:
            self._stopping.set()
            self._consumer.request_stop()
            tasks = [task for task in (consuming, stopped, learning) if task is not None]
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            try:
                await self._producer.stop()
            finally:
                cache = None if self._memory is None else self._memory.cache
                if cache is not None:
                    await cache.client.close()
                if self.health is not None:
                    await self.health.stop()
                self._processor = None
                self._running = False
            logger.info("immune engine stopped", extra={"action": "immune_engine_stopped"})

    async def _connect(self, stop: asyncio.Event) -> bool:
        attempts = 0
        while not stop.is_set():
            try:
                await self._producer.start()
                return True
            except (KafkaError, OSError) as error:
                attempts += 1
                logger.warning(
                    "immune engine kafka connection unavailable",
                    extra={"action": "immune_connect_retry", "error_type": type(error).__name__},
                )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(
                        stop.wait(), timeout=self._retry.backoff_seconds(min(attempts, 32))
                    )
        return False

    async def _health(self) -> HttpResult:
        return HttpResult(200, b'{"status":"ok"}')

    async def _ready(self) -> HttpResult:
        database = await self._database.health_check()
        ready = (
            self._processor is not None
            and self._consumer.connected
            and self._producer.started
            and database.healthy
            and not self._stopping.is_set()
        )
        dqn = self._processor.dqn if self._processor is not None else None
        return HttpResult(
            200 if ready else 503,
            json.dumps(
                {
                    "status": "ready" if ready else "not_ready",
                    "rule_policy_version": self._policy.version,
                    "dqn_policy_version": None if dqn is None else dqn.policy.policy_version,
                    "immune_memory": self._memory is not None,
                    "immune_memory_cache": self._memory is not None
                    and self._memory.cache is not None,
                    "database": database.healthy,
                }
            ).encode(),
        )

    async def _metrics_page(self) -> HttpResult:
        return HttpResult(200, render(self._metrics.registry), METRICS_CONTENT_TYPE)
