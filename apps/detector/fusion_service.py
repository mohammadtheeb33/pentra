"""Registry-backed composition wired into the existing detector worker lifecycle."""

import asyncio
import logging

from apps.detector.autoencoder import AutoencoderRuntime
from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.fusion_pipeline import FusionPipeline
from apps.detector.interfaces import DetectorRuntime
from apps.detector.runtime import RuntimeDetector
from apps.detector.service import DetectorService
from apps.detector.settings import DetectorWorkerSettings, FusionServiceSettings
from apps.detector.statistical import StatisticalRuntime
from packages.autoencoder.errors import DeviceError
from packages.database import Database
from packages.detection.errors import ArtifactMissingError, ArtifactStorageError
from packages.fusion.history import DatabaseScoreHistorySource
from packages.fusion.novelty import load_baseline
from packages.fusion.policy import DetectorName, FusionPolicy
from packages.fusion.storage import DatabaseFusionStore
from packages.kafka import FEATURE_VECTORS_TOPIC, KafkaBatchConsumer, KafkaProducer, RetryPolicy
from packages.model_registry.errors import NoActiveModelError, StorageError
from packages.model_registry.service import ModelRegistry
from packages.statistical.history import DatabaseBaselineSource

logger = logging.getLogger(__name__)


def fusion_service(
    settings: FusionServiceSettings, registry: ModelRegistry, database: Database
) -> DetectorService:
    """Cache both approved models once; incompatible/corrupt artifacts always fail startup."""
    metrics = FusionMetrics()
    store = DatabaseFusionStore(database)
    novelty_baseline = (
        None
        if settings.fusion_novelty_baseline_path is None
        or settings.fusion_novelty_baseline_sha256 is None
        else load_baseline(
            settings.fusion_novelty_baseline_path, settings.fusion_novelty_baseline_sha256
        )
    )
    policy = FusionPolicy.from_settings(settings, novelty_baseline=novelty_baseline)
    if novelty_baseline is not None:
        metrics.novelty_baseline_created.set(novelty_baseline.created_at.timestamp())
        metrics.novelty_baseline_budget.set(novelty_baseline.budgets[0])
        logger.info(
            "fusion novelty baseline loaded",
            extra={
                "action": "fusion_novelty_baseline_loaded",
                "baseline_sha256": novelty_baseline.sha256,
                "feature_set_version": novelty_baseline.feature_set_version,
                "reference_rows": novelty_baseline.reference_rows,
                "period_end": novelty_baseline.period_end.isoformat(),
            },
        )
    producer = KafkaProducer.from_settings(settings, client_id=settings.app_name)

    async def load() -> DetectorRuntime:
        detectors: dict[DetectorName, DetectorRuntime | None] = {
            "isolation_forest": None,
            "autoencoder": None,
            "statistical": StatisticalRuntime(
                DatabaseBaselineSource(database), settings, log_events=False
            ),
        }
        for name in ("isolation_forest", "autoencoder"):
            try:
                if name == "isolation_forest":
                    detectors["isolation_forest"] = await RuntimeDetector.load_active(
                        registry,
                        model_name=settings.detector_model_name,
                        expected_version=settings.detector_model_version,
                        log_events=False,
                    )
                else:
                    detectors["autoencoder"] = await AutoencoderRuntime.load_active(
                        registry,
                        model_name=settings.autoencoder_model_name,
                        expected_version=settings.autoencoder_model_version,
                        device=settings.autoencoder_device,
                        batch_size=settings.autoencoder_inference_batch_size,
                        log_events=False,
                    )
            except (
                NoActiveModelError,
                StorageError,
                ArtifactMissingError,
                ArtifactStorageError,
                DeviceError,
            ) as error:
                pinned = (
                    settings.detector_model_version
                    if name == "isolation_forest"
                    else settings.autoencoder_model_version
                )
                if isinstance(error, NoActiveModelError) and pinned is not None:
                    raise
                if policy.mode == "strict":
                    raise
                logger.warning(
                    "fusion starting with unavailable model",
                    extra={
                        "action": "fusion_model_unavailable",
                        "detector": name,
                        "error_type": type(error).__name__,
                    },
                )
        return FusionRuntime(
            policy,
            detectors,
            store=store,
            metrics=metrics,
            history=DatabaseScoreHistorySource(database),
            log_events=settings.log_event_lifecycle,
            novelty_baseline=novelty_baseline,
        )

    def pipeline(runtime: DetectorRuntime, stopping: asyncio.Event) -> FusionPipeline:
        if not isinstance(runtime, FusionRuntime):
            raise TypeError("fusion pipeline requires its fusion runtime")
        return FusionPipeline(
            detector=runtime,
            store=store,
            producer=producer,
            producer_name=settings.app_name,
            consumer_group=settings.fusion_consumer_group,
            stopping=stopping,
            retry_policy=RetryPolicy(
                max_attempts=1,
                initial_backoff_seconds=settings.kafka_retry_initial_backoff_ms / 1000,
                max_backoff_seconds=settings.kafka_retry_max_backoff_ms / 1000,
            ),
            publish_timeout_seconds=settings.detector_publish_timeout_seconds,
            metrics=metrics,
            max_transient_attempts=settings.fusion_max_transient_attempts,
            source_commit_timeout_seconds=settings.fusion_source_commit_timeout_seconds,
        )

    worker = DetectorWorkerSettings.model_validate(
        {
            **settings.model_dump(),
            "detector_consumer_group": settings.fusion_consumer_group,
            "detector_health_port": settings.fusion_health_port,
            "detector_model_version": None,
        }
    )
    return DetectorService(
        settings=worker,
        store=None,
        loader=load,
        pipeline_factory=pipeline,
        metrics=metrics,
        producer=producer,
        consumer=KafkaBatchConsumer.from_settings(
            settings,
            topics=(FEATURE_VECTORS_TOPIC,),
            group_id=settings.fusion_consumer_group,
            client_id=settings.app_name,
            poll_timeout_ms=settings.detector_poll_timeout_ms,
            max_records=settings.detector_batch_max_records,
            idle_calls=True,
        ),
    )
