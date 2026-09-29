"""The immune worker's lifecycle: shadow-DQN loading, Kafka, readiness and cleanup.

The rule policy is always available. A shadow DQN is loaded once at startup, only when
configured, from the model registry's *active* ``dqn`` version. If it is unavailable,
invalid or incompatible, the worker logs it, exposes ``adis_immune_dqn_available 0``
and runs rule-only. The DQN is never loaded per event.
"""

import asyncio
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Self

from aiokafka.errors import KafkaError

from apps.immune_engine.metrics import ImmuneMetrics
from apps.immune_engine.pipeline import ImmunePipeline
from apps.immune_engine.processor import ImmuneProcessor, LoadedDQN
from apps.immune_engine.settings import ImmuneServiceSettings
from packages.database import Database
from packages.dqn.artifacts import deserialize_policy
from packages.dqn.errors import DQNError
from packages.kafka import FINAL_ANOMALIES_TOPIC, KafkaBatchConsumer, KafkaProducer, RetryPolicy
from packages.model_registry.errors import RegistryError
from packages.model_registry.service import ModelRegistry
from packages.observability.health_server import HealthServer, HttpResult
from packages.observability.metrics import METRICS_CONTENT_TYPE, render
from packages.response import ResponsePolicy

logger = logging.getLogger(__name__)

DQNLoader = Callable[[], Awaitable[LoadedDQN]]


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
    ) -> None:
        self._settings = settings
        self._database = database
        self._consumer = consumer
        self._producer = producer
        self._metrics = metrics or ImmuneMetrics()
        self._dqn_loader = dqn_loader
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
    ) -> Self:
        """Wire Kafka from the settings, without connecting."""
        return cls(
            settings=settings,
            database=database,
            dqn_loader=dqn_loader,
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
            await asyncio.wait({consuming, stopped}, return_when=asyncio.FIRST_COMPLETED)
            if not consuming.done():
                self._stopping.set()
                self._consumer.request_stop()
            await consuming
        finally:
            self._stopping.set()
            self._consumer.request_stop()
            tasks = [task for task in (consuming, stopped) if task is not None]
            for task in tasks:
                if not task.done():
                    task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            try:
                await self._producer.stop()
            finally:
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
                    "database": database.healthy,
                }
            ).encode(),
        )

    async def _metrics_page(self) -> HttpResult:
        return HttpResult(200, render(self._metrics.registry), METRICS_CONTENT_TYPE)
