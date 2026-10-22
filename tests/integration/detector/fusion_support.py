"""Shared set-up for fusion tests against real PostgreSQL, Kafka and trained models."""

import asyncio
from collections.abc import Awaitable, Callable, Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

import pytest
from aiokafka import TopicPartition
from sqlalchemy import func, select

from apps.detector.autoencoder import AutoencoderRuntime
from apps.detector.fusion import FusionRuntime
from apps.detector.fusion_metrics import FusionMetrics
from apps.detector.fusion_pipeline import FusionPipeline
from apps.detector.runtime import RuntimeDetector
from apps.detector.settings import FusionServiceSettings
from apps.detector.statistical import StatisticalRuntime
from ml.datasets.features import DatabaseFeatureSource
from ml.training.autoencoder import AETrainingResult
from ml.training.isolation_forest import TrainingResult
from ml.training.registered import train_registered as train_forest
from ml.training.registered_autoencoder import train_registered as train_ae
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.models import AnomalyResultRecord
from packages.detection.model import ForestParameters
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.features import EventFeatureVector
from packages.fusion.history import DatabaseScoreHistorySource
from packages.fusion.policy import DetectorName, FusionPolicy
from packages.fusion.storage import DatabaseFusionStore
from packages.kafka import (
    KafkaProducer,
    RetryPolicy,
    Topic,
    deserialize_envelope,
    serialize_envelope,
)
from packages.kafka.consumer import ConsumerRecordLike
from packages.model_registry.autoencoder import AutoencoderValidator
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.isolation_forest import IsolationForestValidator
from packages.model_registry.service import ModelRegistry
from packages.statistical.history import DatabaseBaselineSource
from tests.integration.database.test_feature_training import store_training_history
from tests.integration.kafka.helpers import (
    WAIT_SECONDS,
    committed_offsets,
    read_from,
)
from tests.unit.detection.samples import PLAN
from tests.unit.events.canonical.samples import authentication
from tests.unit.kafka.fakes import ConsumerRecord
from tests.unit.model_registry.helpers import MemoryStorage

# Settings a deployment would not normally set; every FUSION_* policy value is left at
# its default so the tests exercise the default configuration.
_POLICY_VARIABLES = (
    "FUSION_MODE",
    "FUSION_POLICY_REVISION",
    "FUSION_IF_WEIGHT",
    "FUSION_AE_WEIGHT",
    "FUSION_STAT_WEIGHT",
    "FUSION_MAX_TRANSIENT_ATTEMPTS",
    "FUSION_SOURCE_COMMIT_TIMEOUT_SECONDS",
    "DETECTOR_MODEL_VERSION",
    "AUTOENCODER_MODEL_VERSION",
)


class Crash(BaseException):
    """A process death at a chosen point: nothing in the pipeline may handle it."""


@dataclass(frozen=True)
class Approved:
    """A registry with approved, active Isolation Forest and Autoencoder versions."""

    registry: ModelRegistry
    forest: TrainingResult
    ae: AETrainingResult
    history: list[EventFeatureVector]


async def approved_models(database: Database) -> Approved:
    """Train both models on stored training-host history and activate them."""
    history = await store_training_history(database)
    registry = ModelRegistry(
        database,
        MemoryStorage(),
        validators={
            "isolation_forest": IsolationForestValidator(),
            "autoencoder": AutoencoderValidator(),
        },
    )
    source = DatabaseFeatureSource(database)
    audit = AuditContext(actor="integration-test", reason="Synthetic fusion resilience tests")
    forest_key = ModelKey(
        model_type="isolation_forest", model_name="isolation_forest", version="forest-v1"
    )
    ae_key = ModelKey(model_type="autoencoder", model_name="autoencoder", version="ae-v1")
    forest, _ = await train_forest(
        source,
        registry,
        key=forest_key,
        plan=PLAN,
        parameters=ForestParameters(n_estimators=8),
        audit=audit,
    )
    ae, _ = await train_ae(
        source,
        registry,
        key=ae_key,
        plan=PLAN,
        parameters=AEParameters(hidden_dims=(8, 4), latent_dim=2, epochs=2),
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal", reason="Synthetic normal history", host_ids=("training-host",)
        ),
        audit=audit,
    )
    await registry.activate_version(forest_key, audit=audit)
    await registry.activate_version(ae_key, audit=audit)
    return Approved(registry, forest, ae, history)


def worker_environment(monkeypatch: pytest.MonkeyPatch, group: str) -> None:
    """Test-only groups, ports and poll timeouts; the fusion policy stays default."""
    for name in _POLICY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    for name, value in {
        "FUSION_CONSUMER_GROUP": f"{group}-fusion",
        "FUSION_HEALTH_PORT": "0",
        "DETECTOR_POLL_TIMEOUT_MS": "100",
        "SUPABASE_SERVICE_ROLE_KEY": "unused-memory-storage-test",
        "FEATURE_GENERATOR_CONSUMER_GROUP": f"{group}-features",
        "FEATURE_GENERATOR_HEALTH_PORT": "0",
        "FEATURE_GENERATOR_POLL_TIMEOUT_MS": "100",
        "FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS": "0",
    }.items():
        monkeypatch.setenv(name, value)


def login(host_id: str, at: datetime, trace_id: str) -> AnyCanonicalEvent:
    """A failed login of ``host_id`` received at ``at``."""
    return parse_canonical_event(
        authentication(
            host_id=host_id,
            timestamp=at.isoformat(),
            received_at=at.isoformat(),
            trace_id=trace_id,
        )
    )


def about(event_id: UUID, event_type: str) -> Callable[[ConsumerRecordLike], bool]:
    """Match envelopes of ``event_type`` whose payload concerns ``event_id``."""

    def matches(record: ConsumerRecordLike) -> bool:
        envelope = deserialize_envelope(record.value)
        return envelope.event_type == event_type and envelope.payload.get("event_id") == str(
            event_id
        )

    return matches


async def published_row(database: Database, result_id: UUID) -> AnomalyResultRecord:
    """Wait until the anomaly result row exists and its publication is recorded."""
    async with asyncio.timeout(WAIT_SECONDS):
        while True:
            async with database.session() as session:
                row = await session.get(AnomalyResultRecord, result_id)
                if row is not None and row.published_at is not None:
                    return row
            await asyncio.sleep(0.05)


async def rows(database: Database) -> int:
    """Stored anomaly results."""
    async with database.session() as session:
        count = await session.scalar(select(func.count()).select_from(AnomalyResultRecord))
    return int(count or 0)


async def committed_past(
    settings: KafkaSettings,
    group: str,
    record: ConsumerRecordLike,
    tasks: Iterable[asyncio.Task[Any]],
) -> None:
    """Wait until ``group`` committed beyond ``record``, failing fast if a worker died."""
    partition = TopicPartition(record.topic, record.partition)
    async with asyncio.timeout(WAIT_SECONDS):
        while True:
            for task in tasks:
                if task.done():
                    task.result()
                    pytest.fail("a worker stopped")
            committed = (await committed_offsets(settings, group, [partition]))[partition]
            if committed is not None and committed > record.offset:
                return
            await asyncio.sleep(0.1)


# --------------------------------------------------------------------- crash recovery


async def fusion_runtime(
    settings: FusionServiceSettings,
    registry: ModelRegistry,
    database: Database,
    store: DatabaseFusionStore,
    metrics: FusionMetrics,
) -> FusionRuntime:
    """What the fusion worker loads at start-up: the active models and the history."""
    detectors: dict[DetectorName, Any] = {
        "isolation_forest": await RuntimeDetector.load_active(
            registry, model_name=settings.detector_model_name, log_events=False
        ),
        "autoencoder": await AutoencoderRuntime.load_active(
            registry,
            model_name=settings.autoencoder_model_name,
            device="cpu",
            batch_size=settings.autoencoder_inference_batch_size,
            log_events=False,
        ),
        "statistical": StatisticalRuntime(
            DatabaseBaselineSource(database), settings, log_events=False
        ),
    }
    return FusionRuntime(
        FusionPolicy.from_settings(settings),
        detectors,
        store=store,
        metrics=metrics,
        history=DatabaseScoreHistorySource(database),
    )


FAST_RETRIES = RetryPolicy(max_attempts=1, initial_backoff_seconds=0.01, max_backoff_seconds=0.05)


class Process:
    """One fusion worker process: fresh runtime state, shared database and broker."""

    def __init__(
        self,
        approved: Approved,
        database: Database,
        producer: KafkaProducer,
        *,
        store: DatabaseFusionStore | None = None,
        retry_policy: RetryPolicy = FAST_RETRIES,
        timeout_seconds: float = 10.0,
    ) -> None:
        self.approved, self.database, self.producer = approved, database, producer
        self.store = store or DatabaseFusionStore(database)
        self.metrics = FusionMetrics()
        self.retry_policy, self.timeout_seconds = retry_policy, timeout_seconds

    async def handle(self, records: Sequence[ConsumerRecordLike]) -> None:
        """Load the models like a start-up, then handle one batch."""
        settings = load_settings(FusionServiceSettings)
        runtime = await fusion_runtime(
            settings, self.approved.registry, self.database, self.store, self.metrics
        )
        pipeline = FusionPipeline(
            detector=runtime,
            store=self.store,
            producer=self.producer,
            producer_name="adis-fusion-it",
            consumer_group="adis-fusion-it",
            stopping=asyncio.Event(),
            retry_policy=self.retry_policy,
            publish_timeout_seconds=self.timeout_seconds,
            metrics=self.metrics,
            source_commit_timeout_seconds=1.0,
        )
        await pipeline(records)


def feature_record(vector: EventFeatureVector, offset: int) -> ConsumerRecord:
    """The ``adis.features`` record the feature generator published for ``vector``."""
    return ConsumerRecord(
        topic=Topic.FEATURES.value,
        partition=0,
        offset=offset,
        value=serialize_envelope(
            vector.to_envelope(producer="adis-feature-generator", trace_id="a" * 32)
        ),
        key=vector.host_id.encode(),
    )


async def final_messages(
    settings: KafkaSettings, start: dict[TopicPartition, int], vector: EventFeatureVector
) -> list[ConsumerRecordLike]:
    """Every final result published for ``vector`` since ``start``."""
    return await read_from(
        settings,
        start,
        lambda record: (
            deserialize_envelope(record.value).payload.get("feature_vector_id") == str(vector.id)
        ),
    )


def crash_once[**P, R](
    call: Callable[P, Awaitable[R]], *, when: Callable[..., bool] | None = None
) -> Callable[P, Awaitable[R]]:
    """Wrap ``call`` so that its first matching invocation kills the process instead."""
    crashed = False

    async def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        nonlocal crashed
        if not crashed and (when is None or when(*args, **kwargs)):
            crashed = True
            raise Crash
        return await call(*args, **kwargs)

    return wrapper
