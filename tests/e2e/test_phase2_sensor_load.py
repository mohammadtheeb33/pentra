"""The sensor path under load (Step 2.22): entity windows from NetFlow to final decisions.

Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL`` and
``TEST_KAFKA_BOOTSTRAP_SERVERS``). One entity-scoped NetFlow network (``10.20.0.0/16``) with
``ADIS_SENSOR_ENTITIES`` active addresses (default 200). For each rate of
``ADIS_SENSOR_RATES`` (flows per second, default ``200,1000``) flows are stored and
published in real time for ``ADIS_SENSOR_SECONDS`` (default 120); then one address scans
at ``ADIS_SENSOR_BURST_RATE`` flows per second (default 5,000) for
``ADIS_SENSOR_BURST_SECONDS`` (default 60). The real feature generator (tick cadence,
``FEATURE_GENERATOR_ENTITY_TICK_SECONDS`` 10) and a window fusion worker
(``weighted-mean-v7``, ``FUSION_INPUT=windows``) run in this process.

Measured per phase (docs/PHASE2_UNIVERSITY_PLAN.md Step 2.22):

- **decision and delivery** per window (``latency_ms`` of ``anomaly_delivered``): p50, p95,
  p99, mean;
- **tick to final decision**: a window's ``window_end`` to its anomaly's ``published_at``;
- **backlog**: windows stored and not yet decided, at the end of input and its peak; the
  time to drain it;
- **memory**: the generator's held window records and entities (and the process RSS
  where ``/proc`` exists);
- **loss**: every stored window is decided exactly once.

Not yet run (it needs the services). ``ADIS_SENSOR_REPORT`` writes the report as JSON.
"""

import asyncio
import json
import logging
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest
from sqlalchemy import func, select, text

from apps.detector.fusion_service import fusion_service
from apps.detector.settings import FusionServiceSettings
from apps.feature_generator.service import FeatureGeneratorService
from apps.feature_generator.settings import FeatureGeneratorServiceSettings
from packages.config import KafkaSettings, load_settings
from packages.database import Database
from packages.database.models import AnomalyResultRecord, FeatureVectorRecord
from packages.database.repositories import SecurityEventRepository
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event, to_envelope
from packages.kafka import FEATURE_WINDOWS_TOPIC, KafkaProducer, Topic
from tests.e2e.test_phase2_latency import summary
from tests.integration.detector.fusion_support import approved_models, worker_environment
from tests.integration.kafka.helpers import commit_group_offsets, end_offsets
from tests.services import require_variable
from tests.unit.events.canonical.samples import network as network_flow

pytestmark = pytest.mark.e2e
EXPORTER = "router-1"
SLICE = 0.1  # seconds between publishing bursts


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Load runs need the real services and a quiet machine: opt-in only."""
    require_variable("TEST_E2E", "set TEST_E2E=1 to run the sensor load matrix")


def _number(name: str, default: float) -> float:
    return float(os.environ.get(name, default))


async def _sensor_network(database: Database) -> tuple[UUID, UUID]:
    """An agent and its entity-scoped NetFlow network over 10.20.0.0/16."""
    async with database.transaction() as session:
        agent = await session.scalar(
            text(
                "INSERT INTO adis.agents (name, hostname, os_type, agent_version) "
                "VALUES ('sensor', :host, 'linux', '1.0') RETURNING id"
            ),
            {"host": EXPORTER},
        )
        workspace = await session.scalar(
            text(
                "INSERT INTO adis.workspaces (name, kind, created_by) "
                "VALUES ('Load', 'shared', 'tester') RETURNING id"
            )
        )
        network = await session.scalar(
            text(
                """
                INSERT INTO adis.network_profiles
                    (id, workspace_id, agent_id, name, source_kind, cidrs, settings,
                     scope_mode, authorized_by, authorization_note)
                VALUES (gen_random_uuid(), :workspace, :agent, :name, 'netflow',
                        '["10.20.0.0/16"]', '{}', 'entity', 'tester', 'owned by the test suite')
                RETURNING id
                """
            ),
            {"workspace": workspace, "agent": agent, "name": f"load-{int(time.time())}"},
        )
    assert isinstance(agent, UUID)
    assert isinstance(network, UUID)
    return agent, network


def _flow(agent: UUID, at: datetime, source: str, target: str, port: int) -> AnyCanonicalEvent:
    return parse_canonical_event(
        network_flow(
            host_id=EXPORTER,
            agent_id=str(agent),
            timestamp=at.isoformat(),
            received_at=at.isoformat(),
            src_ip=source,
            dst_ip=target,
            src_port=40_000 + port % 20_000,
            dst_port=port,
        )
    )


def _rss_bytes() -> int | None:
    status = Path("/proc/self/status")
    if not status.exists():
        return None
    for line in status.read_text(encoding="utf-8").splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) * 1024
    return None


async def _counts(database: Database, network: UUID, since: datetime) -> tuple[int, int]:
    """Windows stored since ``since``, and those with a published final decision."""
    async with database.session() as session:
        stored = await session.scalar(
            select(func.count())
            .select_from(FeatureVectorRecord)
            .where(
                FeatureVectorRecord.network_id == network,
                FeatureVectorRecord.window_trigger == "tick",
                FeatureVectorRecord.window_end >= since,
            )
        )
        decided = await session.scalar(
            select(func.count())
            .select_from(AnomalyResultRecord)
            .join(
                FeatureVectorRecord, FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id
            )
            .where(
                FeatureVectorRecord.network_id == network,
                FeatureVectorRecord.window_trigger == "tick",
                FeatureVectorRecord.window_end >= since,
                AnomalyResultRecord.published_at.is_not(None),
            )
        )
    return int(stored or 0), int(decided or 0)


async def _phase(
    name: str,
    flows: list[tuple[str, str, int]],
    rate: float,
    *,
    agent: UUID,
    network: UUID,
    database: Database,
    producer: KafkaProducer,
    tasks: list[asyncio.Task[None]],
    generator: FeatureGeneratorService,
    caplog: pytest.LogCaptureFixture,
) -> dict[str, Any]:
    caplog.clear()
    began_at = datetime.now(UTC)
    started = time.perf_counter()
    per_slice = max(1, round(rate * SLICE))
    backlog_peak = 0
    for first in range(0, len(flows), per_slice):
        now = datetime.now(UTC)
        burst = [_flow(agent, now, *flow) for flow in flows[first : first + per_slice]]
        async with database.transaction() as session:
            await SecurityEventRepository(session).store_events_batch(burst)
        for event in burst:
            await producer.publish(
                Topic.SECURITY_EVENTS, to_envelope(event, producer="normalizer"), key=EXPORTER
            )
        if first // per_slice % 20 == 0:
            stored, decided = await _counts(database, network, began_at)
            backlog_peak = max(backlog_peak, stored - decided)
        wait = started + (first + per_slice) / rate - time.perf_counter()
        if wait > 0:
            await asyncio.sleep(wait)
    published = time.perf_counter()
    await asyncio.sleep(30)  # the last ticks close once the lateness has passed
    stored, decided = await _counts(database, network, began_at)
    backlog_end = stored - decided
    async with asyncio.timeout(600):
        while (current := await _counts(database, network, began_at))[1] < current[0]:
            for task in tasks:
                if task.done():
                    task.result()
                    pytest.fail("a worker stopped")
            await asyncio.sleep(1)
    drained = time.perf_counter()
    async with database.session() as session:
        spans = (
            await session.execute(
                select(AnomalyResultRecord.published_at, FeatureVectorRecord.window_end)
                .join(
                    FeatureVectorRecord,
                    FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id,
                )
                .where(
                    FeatureVectorRecord.network_id == network,
                    FeatureVectorRecord.window_trigger == "tick",
                    FeatureVectorRecord.window_end >= began_at,
                )
            )
        ).all()
    processing = [
        float(record.__dict__["latency_ms"]) / 1000
        for record in caplog.records
        if record.__dict__.get("action") == "anomaly_delivered"
    ]
    to_final = [(done - end).total_seconds() for done, end in spans if done is not None]
    windows = generator.pipeline.windows if generator.pipeline is not None else None
    return {
        "phase": name,
        "flows_per_second": rate,
        "flows": len(flows),
        "windows": current[0],
        "decided": current[1],
        "processing": (summary(processing) if processing else {})
        | ({"mean_ms": round(sum(processing) / len(processing) * 1000, 2)} if processing else {}),
        "tick_to_final": summary(to_final) if to_final else {},
        "backlog_peak": backlog_peak,
        "backlog_at_end_of_input": backlog_end,
        "drain_seconds": round(drained - published, 1),
        "window_entities": None if windows is None else windows.entities,
        "window_held_records": None if windows is None else windows.held_records,
        "rss_bytes": _rss_bytes(),
    }


async def test_the_sensor_load_matrix(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    producer: KafkaProducer,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    approved = await approved_models(migrated_database)
    worker_environment(monkeypatch, unique_group)
    for name, value in {
        "LOG_EVENT_LIFECYCLE": "false",
        "FEATURE_GENERATOR_ENTITY_CADENCE": "tick",
        "FEATURE_GENERATOR_ENTITY_TICK_SECONDS": "10",
        "FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS": "2",
        "FUSION_ALGORITHM": "weighted-mean-v7",
        "FUSION_INPUT": "windows",
        "FUSION_CONSUMER_GROUP": f"{unique_group}-fusion-windows",
    }.items():
        monkeypatch.setenv(name, value)
    for group, topic in (
        ("fusion-windows", FEATURE_WINDOWS_TOPIC),
        ("features", Topic.SECURITY_EVENTS),
    ):
        await commit_group_offsets(
            kafka_settings, f"{unique_group}-{group}", await end_offsets(kafka_settings, [topic])
        )
    agent, network = await _sensor_network(migrated_database)
    settings = load_settings(FusionServiceSettings)
    worker = fusion_service(settings, approved.registry, migrated_database)
    generator = FeatureGeneratorService.from_settings(
        load_settings(FeatureGeneratorServiceSettings)
    )
    stop = asyncio.Event()
    tasks = [asyncio.create_task(worker.run(stop)), asyncio.create_task(generator.run(stop))]
    caplog.set_level(logging.INFO, logger="apps.detector.fusion_pipeline")
    entities = int(_number("ADIS_SENSOR_ENTITIES", 200))
    seconds = _number("ADIS_SENSOR_SECONDS", 120)
    addresses = [f"10.20.{index // 250}.{index % 250 + 1}" for index in range(entities)]
    external = [f"198.51.100.{index % 250 + 1}" for index in range(400)]
    rows: list[dict[str, Any]] = []
    common = {
        "agent": agent,
        "network": network,
        "database": migrated_database,
        "producer": producer,
        "tasks": tasks,
        "generator": generator,
        "caplog": caplog,
    }
    try:
        await asyncio.sleep(3)
        for rate in (
            float(value) for value in os.environ.get("ADIS_SENSOR_RATES", "200,1000").split(",")
        ):
            total = int(rate * seconds)
            flows = [
                (
                    addresses[index % entities],
                    external[index % len(external)]
                    if index % 3
                    else addresses[(index * 7) % entities],
                    (443, 53, 80, 22)[index % 4],
                )
                for index in range(total)
            ]
            rows.append(await _phase(f"steady-{rate:g}", flows, rate, **common))  # type: ignore[arg-type]
            print(json.dumps(rows[-1]), flush=True)  # noqa: T201 - the measurement is the output
        burst_rate = _number("ADIS_SENSOR_BURST_RATE", 5_000)
        burst = [
            (addresses[0], "10.20.200.9", 1 + index % 65_000)
            for index in range(int(burst_rate * _number("ADIS_SENSOR_BURST_SECONDS", 60)))
        ]
        rows.append(await _phase("scan-burst", burst, burst_rate, **common))  # type: ignore[arg-type]
        print(json.dumps(rows[-1]), flush=True)  # noqa: T201
    finally:
        stop.set()
        await asyncio.gather(*tasks, return_exceptions=True)
    report = {"entities": entities, "seconds_per_rate": seconds, "phases": rows}
    print(json.dumps(report, indent=2))  # noqa: T201
    if target := os.environ.get("ADIS_SENSOR_REPORT"):
        await asyncio.to_thread(
            Path(target).write_text, json.dumps(report, indent=2) + "\n", encoding="utf-8"
        )
    assert all(row["decided"] == row["windows"] for row in rows)  # no window lost
    assert rows[0]["processing"].get("p99_ms", 0) <= 150
