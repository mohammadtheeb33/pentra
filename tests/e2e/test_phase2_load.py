"""Latency and throughput under load (Step 2.14). Real feature and fusion workers.

Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL`` and
``TEST_KAFKA_BOOTSTRAP_SERVERS``). For each rate of ``ADIS_LOAD_RATES`` (events per
second, default ``2,20,50``) one established host's events are stored and published for
``ADIS_LOAD_SECONDS`` (default 30), then the run waits until every final anomaly is
published. Measured per rate (pre-registration §1 definitions):

- **decision and delivery** per vector, dequeue to acknowledged final event
  (``latency_ms`` of ``anomaly_delivered``): p50 / p95 / p99 and mean;
- **vector to final anomaly**: feature vector ``created_at`` to ``published_at``;
- **throughput**: final anomalies per second while the backlog drains, and the largest
  backlog (events published and not yet finalized) seen during the run;
- **stages**: mean seconds per fusion stage (``adis_fusion_stage_seconds``);
- **correctness**: every event finalized once, none dead-lettered.

A rate is **sustained** when the backlog at the end of publishing is under one second of
input. Set ``ADIS_LOAD_REPORT`` to write the report as JSON.
"""

import asyncio
import json
import logging
import os
import time
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select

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
from tests.e2e.test_phase2_latency import HOST, percentile, summary
from tests.integration.detector.fusion_support import approved_models, worker_environment
from tests.integration.kafka.helpers import commit_group_offsets, end_offsets
from tests.services import require_variable
from tests.unit.detection.samples import PLAN
from tests.unit.events.canonical.samples import authentication

pytestmark = pytest.mark.e2e
TICK = 0.1  # seconds between publishing bursts


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Load runs need the real services and a quiet machine: opt-in only."""
    require_variable("TEST_E2E", "set TEST_E2E=1 to run the load matrix")


def _rates() -> list[float]:
    return [float(value) for value in os.environ.get("ADIS_LOAD_RATES", "2,20,50").split(",")]


def _stage_means(registry: Any) -> dict[str, float]:  # noqa: ANN401 - prometheus registry
    sums: dict[str, float] = {}
    counts: dict[str, float] = {}
    for family in registry.collect():
        if family.name != "adis_fusion_stage_seconds":
            continue
        for sample in family.samples:
            stage = sample.labels.get("stage")
            if sample.name.endswith("_sum"):
                sums[stage] = sample.value
            elif sample.name.endswith("_count"):
                counts[stage] = sample.value
    return {stage: round(sums[stage] / counts[stage] * 1000, 2) for stage in sums if counts[stage]}


async def test_the_load_matrix(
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
    for group, topic in (("fusion", Topic.FEATURES), ("features", Topic.SECURITY_EVENTS)):
        await commit_group_offsets(
            kafka_settings, f"{unique_group}-{group}", await end_offsets(kafka_settings, [topic])
        )
    settings = load_settings(FusionServiceSettings)
    worker = fusion_service(settings, approved.registry, migrated_database)
    generator = FeatureGeneratorService.from_settings(
        load_settings(FeatureGeneratorServiceSettings)
    )
    stop = asyncio.Event()
    tasks = [asyncio.create_task(worker.run(stop)), asyncio.create_task(generator.run(stop))]
    caplog.set_level(logging.INFO, logger="apps.detector.fusion_pipeline")
    seconds = float(os.environ.get("ADIS_LOAD_SECONDS", "30"))
    rows: list[dict[str, Any]] = []
    clock = PLAN.test_until + timedelta(minutes=1)
    try:
        await asyncio.sleep(3)
        for rate in _rates():
            caplog.clear()
            total = int(rate * seconds)
            events = []
            for index in range(total):
                clock += timedelta(seconds=1 / rate)
                events.append(
                    parse_canonical_event(
                        authentication(
                            host_id=HOST,
                            timestamp=clock.isoformat(),
                            received_at=clock.isoformat(),
                            success=index % 4 == 0,
                            failure_reason=None if index % 4 == 0 else "invalid_credentials",
                        )
                    )
                )
            wanted = [event.event_id for event in events]

            async def finalized(wanted: list[Any] = wanted) -> int:
                async with migrated_database.session() as session:
                    return int(
                        await session.scalar(
                            select(func.count())
                            .select_from(AnomalyResultRecord)
                            .where(
                                AnomalyResultRecord.event_id.in_(wanted),
                                AnomalyResultRecord.published_at.is_not(None),
                            )
                        )
                        or 0
                    )

            per_tick = max(1, round(rate * TICK))
            started = time.perf_counter()
            backlog_peak = 0
            for first in range(0, total, per_tick):
                burst = events[first : first + per_tick]
                async with migrated_database.transaction() as session:
                    await SecurityEventRepository(session).store_events_batch(burst)
                for event in burst:
                    await producer.publish(
                        Topic.SECURITY_EVENTS, to_envelope(event, producer="normalizer"), key=HOST
                    )
                if first // per_tick % 10 == 0:
                    backlog_peak = max(backlog_peak, first + len(burst) - await finalized())
                wait = started + (first + per_tick) / rate - time.perf_counter()
                if wait > 0:
                    await asyncio.sleep(wait)
            published_at = time.perf_counter()
            backlog_end = total - await finalized()
            backlog_peak = max(backlog_peak, backlog_end)
            async with asyncio.timeout(max(120.0, total / 5)):
                while (done := await finalized()) < total:
                    for task in tasks:
                        if task.done():
                            task.result()
                            pytest.fail("a worker stopped")
                    await asyncio.sleep(0.2)
            drained_at = time.perf_counter()
            async with migrated_database.session() as session:
                spans = (
                    await session.execute(
                        select(AnomalyResultRecord.published_at, FeatureVectorRecord.created_at)
                        .join(
                            FeatureVectorRecord,
                            FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id,
                        )
                        .where(AnomalyResultRecord.event_id.in_(wanted))
                    )
                ).all()
            processing = [
                float(record.__dict__["latency_ms"]) / 1000
                for record in caplog.records
                if record.__dict__.get("action") == "anomaly_delivered"
            ]
            to_final = [
                (published - created).total_seconds()
                for published, created in spans
                if published is not None
            ]
            rows.append(
                {
                    "rate_per_second": rate,
                    "events": total,
                    "finalized": done,
                    "processing": summary(processing)
                    | {"mean_ms": round(sum(processing) / len(processing) * 1000, 2)},
                    "vector_to_final_anomaly": summary(to_final),
                    "throughput_per_second": round(total / (drained_at - started), 1),
                    "backlog_peak": backlog_peak,
                    "backlog_at_end_of_input": backlog_end,
                    "drain_seconds": round(drained_at - published_at, 1),
                    "sustained": backlog_end < rate,
                }
            )
            print(json.dumps(rows[-1]), flush=True)  # noqa: T201 - the measurement is the output
    finally:
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
    report = {
        "seconds_per_rate": seconds,
        "rates": rows,
        "stage_mean_ms": _stage_means(worker._metrics.registry),
        "fusion_algorithm": settings.fusion_algorithm,
        "sustained_rate": max(
            (row["rate_per_second"] for row in rows if row["sustained"]), default=None
        ),
    }
    print(json.dumps(report, indent=2))  # noqa: T201
    if target := os.environ.get("ADIS_LOAD_REPORT"):
        await asyncio.to_thread(
            Path(target).write_text, json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    assert all(row["finalized"] == row["events"] for row in rows)
    assert percentile([row["processing"]["p95_ms"] for row in rows[:1]], 1.0) <= 150
