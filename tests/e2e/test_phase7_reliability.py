"""Phase 7.4: load profiles, failure injection under traffic, and a bounded soak.

The whole pipeline runs in-process (``running_chain``: API, normalizer, feature generator,
fusion with the frozen Phase 7.2 lab models, immune engine with memory and its Redis
cache, response engine in its default dry-run configuration) against the disposable
PostgreSQL, Kafka and Redis containers. Traffic is lab-profile telemetry with a few
injected attacks; load never takes a high-impact path (only ``monitor`` and ``alert`` are
enabled, ``DRY_RUN=true``).

Everything runs in one Python process and one event loop, so throughput here is a lower
bound for a deployment with one process per service; the numbers are measurements of
this machine, not capacity claims.

- ``test_load_profile[SMALL|MEDIUM|LARGE]``: throughput, stage latencies (p50/p95/p99),
  Kafka lag, memory, logical loss and duplicates. ``PHASE7_LOAD_PROFILES`` restricts the
  profiles (comma-separated).
- ``test_faults_under_traffic``: Kafka, PostgreSQL and Redis containers stopped and
  restarted, and every worker killed and restarted, while events keep arriving; then no
  loss, no duplicate at any stage, no high-impact start.
- ``test_bounded_soak``: steady traffic for ``PHASE7_SOAK_SECONDS`` (default 600) while
  memory, tasks, database connections and lag are sampled.

Reports go to the directory named by ``PHASE7_RELIABILITY_DIR`` (or the test's temporary
directory). Opt-in with ``TEST_E2E=1``; the fault test stops shared containers
(``TEST_KAFKA_CONTAINER``, ``TEST_DATABASE_CONTAINER``, ``TEST_REDIS_CONTAINER``).
"""

import asyncio
import ctypes
import gc
import importlib
import json
import os
import random
import time
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final
from uuid import UUID

import numpy as np
import pytest
from sqlalchemy import func, select, text

from ml.datasets.lab_scenarios import LabScenarioConfig, generate, lab_host
from packages.config import KafkaSettings, RedisSettings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    FeatureVectorRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
    SecurityEventRecord,
)
from packages.kafka import Topic
from tests.e2e.phase1.infrastructure import Container
from tests.e2e.phase7.scenarios import address, flow, login
from tests.e2e.phase7.support import (
    frozen_registry,
    fusion_threshold,
    post_all,
    seed_history,
    settle,
)
from tests.e2e.test_full_chain import RAW_TOPICS, TOKEN, Chain, count, running_chain
from tests.integration.kafka.helpers import committed_offsets, end_offsets
from tests.integration.response_engine.support import database_now
from tests.services import require_variable

pytestmark = pytest.mark.e2e


@dataclass(frozen=True)
class Profile:
    """A reproducible load profile."""

    name: str
    events: int
    hosts: int
    attacks: int
    window_minutes: int = 30
    """Event-time span of the traffic (the simulator needs at least 5 s between a host's
    benign events, so the largest profile spreads over more time)."""


PROFILES: Final = (
    Profile("SMALL", 1_000, 5, 2),
    Profile("MEDIUM", 5_000, 20, 5),
    Profile("LARGE", 20_000, 50, 10, window_minutes=40),
)
WINDOW_MINUTES: Final = 30


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Part of the opt-in end-to-end suite."""
    require_variable("TEST_E2E", "set TEST_E2E=1 to run the end-to-end suite")


def rss_bytes() -> int:
    """Resident memory of this process (Windows working set; on POSIX the peak RSS)."""
    if os.name == "nt":

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        windll: Any = getattr(ctypes, "windll")  # noqa: B009 - absent from POSIX stubs
        # HANDLE is pointer-sized: without explicit types ctypes truncates it to 32 bits.
        windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p
        windll.psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(Counters),
            ctypes.c_ulong,
        ]
        windll.psapi.GetProcessMemoryInfo.restype = ctypes.c_int
        if not windll.psapi.GetProcessMemoryInfo(
            windll.kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb
        ):
            raise OSError("GetProcessMemoryInfo failed")
        return int(counters.WorkingSetSize)
    resource: Any = importlib.import_module("resource")
    return int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) * 1024


def traffic(
    name: str,
    hosts: int,
    events: int,
    attacks: int,
    end: datetime,
    window_minutes: int = WINDOW_MINUTES,
) -> list[dict[str, Any]]:
    """Lab-profile telemetry of ``hosts`` over the last ``window_minutes``.

    About ``events`` benign events, plus the injected attacks' events.
    """
    run = generate(
        LabScenarioConfig(
            run_id=f"p7-{name.lower()}",
            start=end - timedelta(minutes=window_minutes),
            duration_minutes=window_minutes,
            hosts=hosts,
            benign_interval_seconds=hosts * window_minutes * 60 / events,
            attacks=attacks,
            seed=74,
        )
    )
    documents = []
    for event in run.events:
        document = event.model_dump(mode="json")
        document.pop("received_at")  # the API stamps receipt
        documents.append(document)
    return documents


def steady(hosts: int, events: int, end: datetime, *, seed: int) -> list[dict[str, Any]]:
    """Benign lab-like flows and logins of ``hosts`` in the five seconds before ``end``."""
    rng = random.Random(seed)
    documents: list[dict[str, Any]] = []
    for index in range(events):
        host_index = 1 + index % hosts
        host, at = lab_host(host_index), end - timedelta(seconds=5 * (events - index) / events)
        if rng.random() < 0.6:
            documents.append(
                flow(
                    host,
                    at,
                    src=address(host_index),
                    dst=f"10.20.{rng.randint(2, 200)}.{rng.randint(1, 250)}",
                    port=rng.choice((443, 80, 53, 22, 5432)),
                    sent=int(rng.lognormvariate(8, 1.2)),
                    received=int(rng.lognormvariate(10, 1.5)),
                )
            )
        else:
            documents.append(
                login(
                    host,
                    at,
                    user=rng.choice(("alice", "bob", "carol", "dave", "deploy", "backup")),
                    success=rng.random() < 0.93,
                    src=f"10.20.{rng.randint(2, 200)}.{rng.randint(1, 250)}",
                    dst=address(host_index),
                )
            )
    return documents


async def lag(kafka: KafkaSettings, group: str) -> dict[str, int]:
    """Records not yet committed by each consumer group of the chain."""
    inputs = {
        "normalizer": RAW_TOPICS,
        "features": [Topic.SECURITY_EVENTS],
        "fusion": [Topic.FEATURES],
        "immune": [Topic.ANOMALIES],
    }
    result: dict[str, int] = {}
    for name, topics in inputs.items():
        ends = await end_offsets(kafka, topics)
        committed = await committed_offsets(kafka, f"{group}-{name}", ends)
        result[name] = sum(end - (committed[p] or 0) for p, end in ends.items())
    return result


def percentiles(values: Sequence[float]) -> dict[str, float | None]:
    """p50, p95 and p99 (seconds), or None when empty."""
    if not values:
        return {"p50": None, "p95": None, "p99": None, "max": None}
    p50, p95, p99 = np.percentile(values, [50, 95, 99])
    return {"p50": float(p50), "p95": float(p95), "p99": float(p99), "max": float(max(values))}


async def stage_latencies(
    database: Database, ids: list[UUID]
) -> dict[str, dict[str, float | None]]:
    """Per-stage latency of ``ids`` from the stored timestamps."""
    async with database.session() as session:
        rows = (
            await session.execute(
                select(
                    SecurityEventRecord.received_at,
                    SecurityEventRecord.created_at,
                    FeatureVectorRecord.created_at,
                    AnomalyResultRecord.created_at,
                )
                .join(
                    FeatureVectorRecord,
                    FeatureVectorRecord.event_id == SecurityEventRecord.event_id,
                )
                .join(
                    AnomalyResultRecord,
                    AnomalyResultRecord.event_id == SecurityEventRecord.event_id,
                )
                .where(SecurityEventRecord.event_id.in_(ids))
            )
        ).all()
        decisions = (
            await session.execute(
                select(AnomalyResultRecord.created_at, PolicyDecisionRecord.created_at)
                .join(
                    PolicyDecisionRecord,
                    PolicyDecisionRecord.anomaly_result_id == AnomalyResultRecord.id,
                )
                .where(
                    AnomalyResultRecord.event_id.in_(ids),
                    PolicyDecisionRecord.policy_type == "rule",
                )
            )
        ).all()
        responses = (
            await session.execute(
                select(PolicyDecisionRecord.created_at, ResponseActionRecord.completed_at)
                .join(
                    ResponseActionRecord,
                    ResponseActionRecord.decision_id == PolicyDecisionRecord.id,
                )
                .join(
                    AnomalyResultRecord,
                    AnomalyResultRecord.id == PolicyDecisionRecord.anomaly_result_id,
                )
                .where(
                    AnomalyResultRecord.event_id.in_(ids),
                    ResponseActionRecord.completed_at.is_not(None),
                )
            )
        ).all()

    def seconds(pairs: Sequence[tuple[datetime, datetime]]) -> list[float]:
        return [(later - earlier).total_seconds() for earlier, later in pairs]

    return {
        "received_to_stored": percentiles(seconds([(r[0], r[1]) for r in rows])),
        "stored_to_features": percentiles(seconds([(r[1], r[2]) for r in rows])),
        "features_to_final_anomaly": percentiles(seconds([(r[2], r[3]) for r in rows])),
        "received_to_final_anomaly": percentiles(seconds([(r[0], r[3]) for r in rows])),
        "final_anomaly_to_decision": percentiles(seconds([(d[0], d[1]) for d in decisions])),
        "decision_to_response_done": percentiles(
            seconds([(r[0], r[1]) for r in responses if r[1] is not None])
        ),
    }


async def duplicates(database: Database) -> dict[str, int]:
    """Rows beyond one per logical identity, per stage."""
    checks = {
        "security_events": "SELECT count(*) - count(DISTINCT event_id) FROM adis.security_events",
        "feature_vectors": "SELECT count(*) - count(DISTINCT event_id) FROM adis.feature_vectors",
        "anomaly_results": "SELECT count(*) - count(DISTINCT (feature_vector_id, fusion_version)) "
        "FROM adis.anomaly_results",
        "rule_decisions": "SELECT count(*) - count(DISTINCT anomaly_result_id) FROM "
        "adis.policy_decisions WHERE policy_type = 'rule'",
        "responses": "SELECT count(*) - count(DISTINCT decision_id) FROM adis.response_actions",
    }
    async with database.session() as session:
        return {
            name: int((await session.execute(text(sql))).scalar_one())
            for name, sql in checks.items()
        }


async def outcome(database: Database, ids: list[UUID]) -> dict[str, Any]:
    """Loss, duplicates and safety counters after a run."""
    stored = await count(database, SecurityEventRecord, SecurityEventRecord.event_id.in_(ids))
    vectors = await count(database, FeatureVectorRecord, FeatureVectorRecord.event_id.in_(ids))
    scored = await count(database, AnomalyResultRecord, AnomalyResultRecord.event_id.in_(ids))
    async with database.session() as session:
        unsafe = int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(ResponseActionRecord)
                    .where(
                        (ResponseActionRecord.impact == "high")
                        & (
                            ResponseActionRecord.started_at.is_not(None)
                            | ResponseActionRecord.dry_run.is_(False)
                        )
                    )
                )
            ).scalar_one()
        )
        statuses = dict(
            (
                await session.execute(
                    select(ResponseActionRecord.status, func.count()).group_by(
                        ResponseActionRecord.status
                    )
                )
            ).all()
        )
    return {
        "accepted": len(ids),
        "stored": stored,
        "feature_vectors": vectors,
        "final_anomalies": scored,
        "logical_loss": len(ids) - scored,
        "duplicates": await duplicates(database),
        "high_impact_started_or_live": unsafe,
        "response_statuses": statuses,
    }


def _report(name: str, document: dict[str, Any], tmp_path: Path) -> None:
    directory = Path(os.environ.get("PHASE7_RELIABILITY_DIR") or tmp_path)
    directory.mkdir(parents=True, exist_ok=True)
    (directory / f"{name}.json").write_text(
        json.dumps(document, indent=2, sort_keys=True, default=str), encoding="utf-8"
    )


def _environment(threshold: float) -> dict[str, str]:
    return {
        # Pre-registered Phase 7 conditions: the frozen fusion version (no level) and its
        # calibrations, and the v1 score bands the threat cut-off was chosen for.
        "FUSION_ALGORITHM": "weighted-mean-v2",
        "RESPONSE_POLICY_ALGORITHM": "baseline-rules-v1",
        "IMMUNE_THREAT_MIN_SCORE": repr(threshold),
        "IMMUNE_MEMORY_CACHE_ENABLED": "true",
        "API_RATE_LIMIT_EVENTS": "1000000",
    }


async def _wait_scored(chain: Chain, database: Database, ids: list[UUID], limit: float) -> float:
    started = time.monotonic()

    async def done() -> bool:
        return await count(
            database, AnomalyResultRecord, AnomalyResultRecord.event_id.in_(ids)
        ) >= len(ids)

    async with asyncio.timeout(limit):
        while not await done():
            for name, task in chain.workers.items():
                if task.done() and not task.cancelled():
                    task.result()
                    pytest.fail(f"the {name} stopped")
            await asyncio.sleep(1)
    return time.monotonic() - started


@pytest.mark.parametrize("profile", PROFILES, ids=[p.name for p in PROFILES])
async def test_load_profile(
    profile: Profile,
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    topics: None,
    unique_group: str,
    redis_settings: RedisSettings,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    wanted = os.environ.get("PHASE7_LOAD_PROFILES", "").strip()
    if wanted and profile.name not in {name.strip() for name in wanted.split(",")}:
        pytest.skip(f"{profile.name} not selected by PHASE7_LOAD_PROFILES")
    db = migrated_database
    registry = await frozen_registry(db)
    now = await database_now(db)
    skew = (datetime.now(UTC) - now).total_seconds()
    events = traffic(
        profile.name, profile.hosts, profile.events, profile.attacks, now, profile.window_minutes
    )
    await seed_history(
        db,
        list(range(1, profile.hosts + 1)),
        until=now - timedelta(minutes=profile.window_minutes, seconds=5),
    )
    ids = [UUID(event["event_id"]) for event in events]
    memory_start = rss_bytes()
    samples: list[dict[str, Any]] = []
    async with running_chain(
        db,
        kafka_settings,
        registry,
        unique_group,
        monkeypatch,
        respond=True,
        **_environment(fusion_threshold()),
    ) as chain:
        started = time.monotonic()
        assert await post_all(chain.client, events, TOKEN) == len(events)
        posted = time.monotonic() - started

        async def sample() -> None:
            while True:
                samples.append(
                    {
                        "t": round(time.monotonic() - started, 1),
                        "rss_mb": round(rss_bytes() / 2**20, 1),
                        "lag": await lag(kafka_settings, unique_group),
                    }
                )
                await asyncio.sleep(5)

        sampler = asyncio.create_task(sample())
        try:
            drained = await _wait_scored(chain, db, ids, limit=3_600)
        finally:
            sampler.cancel()
        elapsed = time.monotonic() - started

        async def progress() -> tuple[int, int]:
            return await count(db, PolicyDecisionRecord), await count(db, ResponseActionRecord)

        await settle(progress, quiet_seconds=4.0, limit=600.0)
        final_lag = await lag(kafka_settings, unique_group)
    result: dict[str, Any] = {
        "profile": profile.__dict__,
        "events_sent": len(events),
        "clock_skew_seconds_host_minus_db": skew,
        "post_seconds": posted,
        "api_accept_rate_eps": len(events) / posted,
        "end_to_end_seconds": elapsed,
        "pipeline_throughput_eps": len(events) / elapsed,
        "drain_after_post_seconds": drained,
        "latency_seconds": await stage_latencies(db, ids),
        "max_lag": {k: max(s["lag"][k] for s in samples) for k in samples[0]["lag"]}
        if samples
        else {},
        "final_lag": final_lag,
        "rss_mb": {"start": memory_start / 2**20, "end": rss_bytes() / 2**20},
        "samples": samples,
        "outcome": await outcome(db, ids),
    }
    _report(f"load_{profile.name.lower()}", result, tmp_path)
    assert result["outcome"]["logical_loss"] == 0
    assert set(result["outcome"]["duplicates"].values()) == {0}
    assert result["outcome"]["high_impact_started_or_live"] == 0
    assert set(final_lag.values()) == {0}


# Killing a worker task in the middle of a query abandons its asyncpg connection (a real
# process crash would let the operating system close it). Measured separately: the
# PostgreSQL, Kafka and Redis outages leak nothing; the warnings come only from the kills,
# so they are finalized and ignored here and recorded as an audit observation.
@pytest.mark.filterwarnings("ignore::ResourceWarning")
@pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")
async def test_faults_under_traffic(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    topics: None,
    unique_group: str,
    redis_settings: RedisSettings,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    db = migrated_database
    selected = {
        name.strip()
        for name in os.environ.get("PHASE7_FAULTS", "kafka,postgresql,redis,workers").split(",")
    }
    kafka = Container(os.environ.get("TEST_KAFKA_CONTAINER", "adis-kafka-1"))
    postgres = Container(os.environ.get("TEST_DATABASE_CONTAINER", "adis-postgres-test-1"))
    redis = Container(os.environ.get("TEST_REDIS_CONTAINER", "adis-redis-1"))
    registry = await frozen_registry(db)
    now = await database_now(db)
    events = traffic("faults", 20, 3_000, 4, now)
    await seed_history(
        db, list(range(1, 21)), until=now - timedelta(minutes=WINDOW_MINUTES, seconds=5)
    )
    ids = [UUID(event["event_id"]) for event in events]
    timeline: list[dict[str, Any]] = []
    faults: list[dict[str, Any]] = []
    started = time.monotonic()

    def mark(name: str, phase: str) -> None:
        faults.append({"fault": name, "phase": phase, "t": round(time.monotonic() - started, 1)})

    async def outage(container: Container, name: str, seconds: float) -> None:
        mark(name, "stop")
        await container.stop()
        try:
            await asyncio.sleep(seconds)
        finally:
            await container.start()
            await container.wait_healthy(120)
            mark(name, "healthy")

    async with running_chain(
        db,
        kafka_settings,
        registry,
        unique_group,
        monkeypatch,
        respond=True,
        **_environment(fusion_threshold()),
    ) as chain:

        async def produce() -> None:
            for first in range(0, len(events), 25):
                await post_all(chain.client, events[first : first + 25], TOKEN, attempts=300)
                await asyncio.sleep(1)

        async def watch() -> None:
            while True:
                timeline.append(
                    {
                        "t": round(time.monotonic() - started, 1),
                        "stored": await count(
                            db, SecurityEventRecord, SecurityEventRecord.event_id.in_(ids)
                        ),
                        "scored": await count(
                            db, AnomalyResultRecord, AnomalyResultRecord.event_id.in_(ids)
                        ),
                    }
                    if await _database_up(db)
                    else {"t": round(time.monotonic() - started, 1), "database": "down"}
                )
                await asyncio.sleep(2)

        producer = asyncio.create_task(produce())
        watcher = asyncio.create_task(watch())
        try:
            await asyncio.sleep(8)
            if "kafka" in selected:
                await outage(kafka, "kafka", 15)
                await asyncio.sleep(10)
            if "postgresql" in selected:
                await outage(postgres, "postgresql", 15)
                await asyncio.sleep(10)
            if "redis" in selected:
                await outage(redis, "redis", 15)
                await asyncio.sleep(5)
            for worker in (
                ()
                if "workers" not in selected
                else (
                    "normalizer",
                    "feature generator",
                    "fusion worker",
                    "immune engine",
                    "response engine",
                )
            ):
                mark(worker, "killed")
                await chain.restart(worker, down_seconds=3)
                mark(worker, "restarted")
                await asyncio.sleep(4)
            await producer
            last_fault = time.monotonic()
            drained = await _wait_scored(chain, db, ids, limit=1_200)

            async def progress() -> tuple[int, int]:
                return await count(db, PolicyDecisionRecord), await count(db, ResponseActionRecord)

            await settle(progress, quiet_seconds=5.0, limit=600.0)
        finally:
            watcher.cancel()
            producer.cancel()
            for container in (kafka, postgres, redis):
                await container.start()
    result: dict[str, Any] = {
        "events_sent": len(events),
        "selected_faults": sorted(selected),
        "faults": faults,
        "drain_after_last_fault_seconds": drained,
        "seconds_since_last_fault_at_drain": time.monotonic() - last_fault,
        "timeline": timeline,
        "outcome": await outcome(db, ids),
    }
    _report(
        "faults_under_traffic" + ("" if len(selected) == 4 else "_" + "_".join(sorted(selected))),
        result,
        tmp_path,
    )
    gc.collect()  # finalize the killed workers' abandoned connections inside this test
    assert result["outcome"]["logical_loss"] == 0
    assert result["outcome"]["stored"] == len(ids)
    assert result["outcome"]["feature_vectors"] == len(ids)
    assert set(result["outcome"]["duplicates"].values()) == {0}
    assert result["outcome"]["high_impact_started_or_live"] == 0


async def _database_up(database: Database) -> bool:
    return (await database.health_check()).healthy


async def test_bounded_soak(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    topics: None,
    unique_group: str,
    redis_settings: RedisSettings,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    db = migrated_database
    seconds = float(os.environ.get("PHASE7_SOAK_SECONDS", "600"))
    registry = await frozen_registry(db)
    now = await database_now(db)
    hosts, rate = 10, 4
    await seed_history(
        db, list(range(1, hosts + 1)), until=now - timedelta(minutes=WINDOW_MINUTES, seconds=5)
    )
    samples: list[dict[str, Any]] = []
    sent: list[UUID] = []
    async with running_chain(
        db,
        kafka_settings,
        registry,
        unique_group,
        monkeypatch,
        respond=True,
        **_environment(fusion_threshold()),
    ) as chain:
        started = time.monotonic()
        batch_index = 0
        next_sample = 0.0
        while time.monotonic() - started < seconds:
            moment = await database_now(db)
            batch = steady(hosts, rate * 5, moment, seed=batch_index)
            batch_index += 1
            await post_all(chain.client, batch, TOKEN)
            sent.extend(UUID(event["event_id"]) for event in batch)
            if time.monotonic() - started >= next_sample:
                async with db.session() as session:
                    connections = int(
                        (
                            await session.execute(
                                text(
                                    "SELECT count(*) FROM pg_stat_activity "
                                    "WHERE datname = current_database()"
                                )
                            )
                        ).scalar_one()
                    )
                samples.append(
                    {
                        "t": round(time.monotonic() - started, 1),
                        "rss_mb": round(rss_bytes() / 2**20, 1),
                        "tasks": len(asyncio.all_tasks()),
                        "db_connections": connections,
                        "lag": await lag(kafka_settings, unique_group),
                        "sent": len(sent),
                    }
                )
                next_sample += 30
            await asyncio.sleep(5)
        drained = await _wait_scored(chain, db, sent, limit=900)
    rss = [s["rss_mb"] for s in samples]
    half = len(rss) // 2
    result: dict[str, Any] = {
        "seconds": seconds,
        "events_sent": len(sent),
        "drain_after_stop_seconds": drained,
        "rss_mb_first_half_mean": float(np.mean(rss[:half])) if half else None,
        "rss_mb_second_half_mean": float(np.mean(rss[half:])) if half else None,
        "tasks_min_max": [min(s["tasks"] for s in samples), max(s["tasks"] for s in samples)],
        "db_connections_min_max": [
            min(s["db_connections"] for s in samples),
            max(s["db_connections"] for s in samples),
        ],
        "samples": samples,
        "outcome": await outcome(db, sent),
    }
    _report("soak", result, tmp_path)
    assert result["outcome"]["logical_loss"] == 0
    assert set(result["outcome"]["duplicates"].values()) == {0}
