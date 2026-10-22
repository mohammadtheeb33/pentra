"""pentra.pdf §3: detection within 150 ms. Real feature and fusion workers, light load.

Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL`` and
``TEST_KAFKA_BOOTSTRAP_SERVERS``). Security events of one established host are stored and
published at ``RATE_PER_SECOND`` (light load: the workers are never behind), through the
real feature generator and the real fusion worker (registry-loaded Isolation Forest and
Autoencoder, statistical history from PostgreSQL, dynamic detection levels). Measured:

- **fusion processing**: one feature vector from dequeue to the acknowledged final
  event (``latency_ms`` of ``anomaly_delivered``; the worker's
  ``adis_detection_latency_seconds``);
- **vector to final anomaly**: feature vector row ``created_at`` to the final result's
  ``published_at``, both from PostgreSQL.

Queueing under sustained overload is a throughput property (ADIS-P7-008), not measured
here. Set ``ADIS_LATENCY_REPORT`` to a path to also write the measurements as JSON.
"""

import asyncio
import json
import logging
import math
import os
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from apps.detector.fusion_service import fusion_service
from apps.detector.settings import FusionServiceSettings
from apps.feature_generator.service import FeatureGeneratorService
from apps.feature_generator.settings import FeatureGeneratorServiceSettings
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.models import AnomalyResultRecord, FeatureVectorRecord
from packages.database.repositories import SecurityEventRepository
from packages.events.canonical import parse_canonical_event, to_envelope
from packages.kafka import KafkaProducer, Topic
from tests.integration.detector.fusion_support import approved_models, worker_environment
from tests.integration.kafka.helpers import commit_group_offsets, end_offsets
from tests.services import require_variable
from tests.unit.detection.samples import PLAN
from tests.unit.events.canonical.samples import authentication

pytestmark = pytest.mark.e2e

EVENTS = 90
WARM_UP = 10  # first vectors load caches and connections; reported, not judged
RATE_PER_SECOND = 2.0
TARGET_SECONDS = 0.150
HOST = "training-host"


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Timing tests need the real services and a quiet machine: opt-in only."""
    require_variable("TEST_E2E", "set TEST_E2E=1 to run the end-to-end latency measurement")


def percentile(values: list[float], fraction: float) -> float:
    """Nearest-rank percentile."""
    ordered = sorted(values)
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def summary(values: list[float]) -> dict[str, float]:
    """p50, p95, p99 and max, in milliseconds."""
    return {
        "p50_ms": round(percentile(values, 0.50) * 1000, 2),
        "p95_ms": round(percentile(values, 0.95) * 1000, 2),
        "p99_ms": round(percentile(values, 0.99) * 1000, 2),
        "max_ms": round(max(values) * 1000, 2),
    }


async def test_detection_latency_under_light_load(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    approved = await approved_models(migrated_database)
    worker_environment(monkeypatch, unique_group)
    monkeypatch.setenv("LOG_EVENT_LIFECYCLE", "false")
    await commit_group_offsets(
        kafka_settings,
        f"{unique_group}-fusion",
        await end_offsets(kafka_settings, [Topic.FEATURES]),
    )
    await commit_group_offsets(
        kafka_settings,
        f"{unique_group}-features",
        await end_offsets(kafka_settings, [Topic.SECURITY_EVENTS]),
    )
    events = []
    for index in range(EVENTS):
        at = PLAN.test_until + timedelta(minutes=1 + index)
        events.append(
            parse_canonical_event(
                authentication(
                    host_id=HOST,
                    timestamp=at.isoformat(),
                    received_at=at.isoformat(),
                    success=index % 4 == 0,
                    failure_reason=None if index % 4 == 0 else "invalid_credentials",
                    trace_id=f"{index + 1:032x}",
                )
            )
        )
    settings = load_settings(FusionServiceSettings)
    worker = fusion_service(settings, approved.registry, migrated_database)
    generator = FeatureGeneratorService.from_settings(
        load_settings(FeatureGeneratorServiceSettings)
    )
    stop = asyncio.Event()
    tasks = [asyncio.create_task(worker.run(stop)), asyncio.create_task(generator.run(stop))]
    caplog.set_level(logging.INFO, logger="apps.detector.fusion_pipeline")
    try:
        await asyncio.sleep(3)  # both consumers joined their groups
        for event in events:
            async with migrated_database.transaction() as session:
                await SecurityEventRepository(session).store_events_batch([event])
            await producer.publish(
                Topic.SECURITY_EVENTS, to_envelope(event, producer="normalizer"), key=HOST
            )
            await asyncio.sleep(1 / RATE_PER_SECOND)
        wanted = {event.event_id for event in events}
        async with asyncio.timeout(120):
            while True:
                for task in tasks:
                    if task.done():
                        task.result()
                        pytest.fail("a worker stopped")
                async with migrated_database.session() as session:
                    rows = (
                        await session.execute(
                            select(
                                AnomalyResultRecord.event_id,
                                AnomalyResultRecord.published_at,
                                AnomalyResultRecord.detection_level,
                                FeatureVectorRecord.created_at,
                            )
                            .join(
                                FeatureVectorRecord,
                                FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id,
                            )
                            .where(
                                AnomalyResultRecord.event_id.in_(wanted),
                                AnomalyResultRecord.published_at.is_not(None),
                            )
                        )
                    ).all()
                if len(rows) == EVENTS:
                    break
                await asyncio.sleep(0.2)
    finally:
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)

    order = {event.event_id: index for index, event in enumerate(events)}
    judged_rows = [row for row in rows if order[row.event_id] >= WARM_UP]
    vector_to_final = [(row.published_at - row.created_at).total_seconds() for row in judged_rows]
    processing = [
        float(record.__dict__["latency_ms"]) / 1000
        for record in caplog.records
        if record.__dict__.get("action") == "anomaly_delivered"
    ]
    assert len(processing) == EVENTS
    judged_processing = processing[WARM_UP:]
    report: dict[str, Any] = {
        "events": EVENTS,
        "warm_up_excluded": WARM_UP,
        "rate_per_second": RATE_PER_SECOND,
        "target_ms": TARGET_SECONDS * 1000,
        "fusion_processing": summary(judged_processing),
        "vector_to_final_anomaly": summary(vector_to_final),
        "warm_up_processing_ms": [round(value * 1000, 2) for value in processing[:WARM_UP]],
        "levels": sorted({row.detection_level for row in rows}),
    }
    print(json.dumps(report, indent=2))  # noqa: T201 - the measurement is the output
    if target := os.environ.get("ADIS_LATENCY_REPORT"):
        await asyncio.to_thread(
            Path(target).write_text, json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    assert all(row.detection_level is not None for row in rows)
    assert percentile(judged_processing, 0.95) <= TARGET_SECONDS
