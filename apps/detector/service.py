"""Detector worker lifecycle: exact-version loading, Kafka, readiness and cleanup."""

import asyncio
import contextlib
import json
import logging
from collections.abc import Awaitable, Callable
from typing import Self

from aiokafka.errors import KafkaError

from apps.detector.autoencoder import AutoencoderMetrics, AutoencoderRuntime
from apps.detector.interfaces import DetectorRuntime
from apps.detector.metrics import DetectorMetrics
from apps.detector.pipeline import DetectorPipeline
from apps.detector.runtime import RuntimeDetector
from apps.detector.settings import (
    AutoencoderServiceSettings,
    DetectorServiceSettings,
    DetectorWorkerSettings,
    StatisticalServiceSettings,
)
from apps.detector.statistical import StatisticalRuntime
from packages.detection.artifacts import ArtifactStore, LocalArtifactStore
from packages.detection.errors import ModelVersionError
from packages.kafka import FEATURE_VECTORS_TOPIC, KafkaBatchConsumer, KafkaProducer, RetryPolicy
from packages.kafka.batch_consumer import BatchHandler
from packages.model_registry.service import ModelRegistry
from packages.observability.health_server import HealthServer, HttpResult
from packages.observability.metrics import METRICS_CONTENT_TYPE, render
from packages.statistical.history import BaselineSource

logger = logging.getLogger(__name__)


class DetectorService:
    """Own one independent detector runtime; change models/policies by restarting.

    Missing/corrupt models fail before consuming any records. Kafka startup outages
    retry; shutdown interrupts retries and leaves unfinished batches uncommitted.
    """

    def __init__(
        self,
        *,
        settings: DetectorWorkerSettings,
        store: ArtifactStore | None,
        consumer: KafkaBatchConsumer,
        producer: KafkaProducer,
        metrics: DetectorMetrics | None = None,
        loader: Callable[[], Awaitable[DetectorRuntime]] | None = None,
        pipeline_factory: Callable[[DetectorRuntime, asyncio.Event], BatchHandler] | None = None,
    ) -> None:
        if loader is None and (settings.detector_model_version is None or store is None):
            raise ModelVersionError("DETECTOR_MODEL_VERSION must name a trained artifact")
        self._settings = settings
        self._version = settings.detector_model_version
        self._store = store
        self._loader = loader
        self._pipeline_factory = pipeline_factory
        self._consumer = consumer
        self._producer = producer
        self._stopping = asyncio.Event()
        self._metrics = metrics or DetectorMetrics()
        self._detector: DetectorRuntime | None = None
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
                host=settings.detector_health_host,
                port=settings.detector_health_port,
                routes=routes,
            )
            if settings.detector_health_port
            else None
        )

    @classmethod
    def from_autoencoder(
        cls, settings: AutoencoderServiceSettings, registry: ModelRegistry
    ) -> Self:
        """Run the approved AE independently from the existing IF/statistical groups."""
        metrics = AutoencoderMetrics()

        async def load() -> DetectorRuntime:
            return await AutoencoderRuntime.load_active(
                registry,
                model_name=settings.autoencoder_model_name,
                expected_version=settings.autoencoder_model_version,
                device=settings.autoencoder_device,
                batch_size=settings.autoencoder_inference_batch_size,
                metrics=metrics,
                log_events=settings.log_event_lifecycle,
            )

        worker = DetectorWorkerSettings.model_validate(
            {
                **settings.model_dump(),
                "detector_consumer_group": settings.autoencoder_consumer_group,
                "detector_health_port": settings.autoencoder_health_port,
                "detector_model_version": None,
            }
        )
        return cls(
            settings=worker,
            store=None,
            metrics=metrics,
            loader=load,
            consumer=KafkaBatchConsumer.from_settings(
                settings,
                topics=(FEATURE_VECTORS_TOPIC,),
                group_id=settings.autoencoder_consumer_group,
                client_id=settings.app_name,
                poll_timeout_ms=settings.detector_poll_timeout_ms,
                max_records=settings.detector_batch_max_records,
            ),
            producer=KafkaProducer.from_settings(settings, client_id=settings.app_name),
        )

    @classmethod
    def from_statistical(cls, settings: StatisticalServiceSettings, source: BaselineSource) -> Self:
        """Run independent statistics using its own consumer group and health port."""
        metrics = DetectorMetrics("statistical")

        async def load() -> DetectorRuntime:
            return StatisticalRuntime(
                source, settings, metrics=metrics, log_events=settings.log_event_lifecycle
            )

        worker = DetectorWorkerSettings.model_validate(
            {
                **settings.model_dump(),
                "detector_consumer_group": settings.statistical_consumer_group,
                "detector_health_port": settings.statistical_health_port,
                "detector_model_version": None,
            }
        )
        return cls(
            settings=worker,
            store=None,
            metrics=metrics,
            loader=load,
            consumer=KafkaBatchConsumer.from_settings(
                settings,
                topics=(FEATURE_VECTORS_TOPIC,),
                group_id=settings.statistical_consumer_group,
                client_id=settings.app_name,
                poll_timeout_ms=settings.detector_poll_timeout_ms,
                max_records=settings.detector_batch_max_records,
            ),
            producer=KafkaProducer.from_settings(settings, client_id=settings.app_name),
        )

    @classmethod
    def from_registry(cls, settings: DetectorServiceSettings, registry: ModelRegistry) -> Self:
        """Use the active deployment, with the same Kafka lifecycle and cached inference."""
        metrics = DetectorMetrics()

        async def load() -> RuntimeDetector:
            return await RuntimeDetector.load_active(
                registry,
                model_name=settings.detector_model_name,
                expected_version=settings.detector_model_version,
                metrics=metrics,
                log_events=settings.log_event_lifecycle,
            )

        return cls(
            settings=settings,
            store=None,
            metrics=metrics,
            loader=load,
            consumer=KafkaBatchConsumer.from_settings(
                settings,
                topics=(FEATURE_VECTORS_TOPIC,),
                group_id=settings.detector_consumer_group,
                client_id=settings.app_name,
                poll_timeout_ms=settings.detector_poll_timeout_ms,
                max_records=settings.detector_batch_max_records,
            ),
            producer=KafkaProducer.from_settings(settings, client_id=settings.app_name),
        )

    @classmethod
    def from_settings(cls, settings: DetectorServiceSettings) -> Self:
        """Wire the existing Kafka and artifact abstractions without connecting."""
        if settings.detector_model_version is None:
            raise ModelVersionError("DETECTOR_MODEL_VERSION must name a trained artifact")
        return cls(
            settings=settings,
            store=LocalArtifactStore(settings.model_local_cache),
            consumer=KafkaBatchConsumer.from_settings(
                settings,
                topics=(FEATURE_VECTORS_TOPIC,),
                group_id=settings.detector_consumer_group,
                client_id=settings.app_name,
                poll_timeout_ms=settings.detector_poll_timeout_ms,
                max_records=settings.detector_batch_max_records,
            ),
            producer=KafkaProducer.from_settings(settings, client_id=settings.app_name),
        )

    async def run(self, stop: asyncio.Event) -> None:
        """Run until stopped or an unrecoverable error occurs, closing all owned resources."""
        if self._running:
            raise RuntimeError("detector service is already running")
        self._running = True
        self._stopping.clear()
        consuming: asyncio.Task[None] | None = None
        stopped: asyncio.Task[bool] | None = None
        try:
            if stop.is_set():
                return
            if self.health is not None:
                await self.health.start()
            if self._loader is not None:
                self._detector = await self._loader()
            else:
                if self._store is None or self._version is None:
                    raise ModelVersionError(
                        "an explicit local model or registry loader is required"
                    )
                self._detector = await RuntimeDetector.load(
                    self._store,
                    self._version,
                    metrics=self._metrics,
                    log_events=self._settings.log_event_lifecycle,
                )
            self._version = self._detector.model_version
            if not await self._connect(stop):
                return
            pipeline: BatchHandler = DetectorPipeline(
                detector=self._detector,
                producer=self._producer,
                producer_name=self._settings.app_name,
                consumer_group=self._settings.detector_consumer_group,
                stopping=self._stopping,
                retry_policy=self._retry,
                publish_timeout_seconds=self._settings.detector_publish_timeout_seconds,
                metrics=self._metrics,
                source_commit_timeout_seconds=(
                    self._settings.detector_source_commit_timeout_seconds
                ),
            )
            if self._pipeline_factory is not None:
                pipeline = self._pipeline_factory(self._detector, self._stopping)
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
                self._detector = None
                self._running = False
            logger.info(
                "detector stopped",
                extra={"action": "detector_stopped", "model_version": self._version},
            )

    async def _connect(self, stop: asyncio.Event) -> bool:
        attempts = 0
        while not stop.is_set():
            try:
                await self._producer.start()
                return True
            except (KafkaError, OSError) as error:
                attempts += 1
                logger.warning(
                    "detector kafka connection unavailable",
                    extra={"action": "detector_connect_retry", "error_type": type(error).__name__},
                )
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(
                        stop.wait(), timeout=self._retry.backoff_seconds(min(attempts, 32))
                    )
        return False

    async def _health(self) -> HttpResult:
        return HttpResult(200, b'{"status":"ok"}')

    async def _ready(self) -> HttpResult:
        broker = False
        if self._producer.started:
            try:
                async with asyncio.timeout(2):
                    await self._producer.ping()
                broker = True
            except (KafkaError, OSError, TimeoutError):
                pass
        runtime_ready = False
        if self._detector is not None:
            with contextlib.suppress(OSError, TimeoutError):
                async with asyncio.timeout(2):
                    runtime_ready = await self._detector.healthy()
        ready = (
            self._detector is not None
            and runtime_ready
            and self._consumer.connected
            and broker
            and not self._stopping.is_set()
        )
        return HttpResult(
            200 if ready else 503,
            json.dumps(
                {
                    "status": "ready" if ready else "not_ready",
                    "model_version": self._version,
                    "model_loaded": self._detector is not None,
                }
            ).encode(),
        )

    async def _metrics_page(self) -> HttpResult:
        return HttpResult(200, render(self._metrics.registry), METRICS_CONTENT_TYPE)
