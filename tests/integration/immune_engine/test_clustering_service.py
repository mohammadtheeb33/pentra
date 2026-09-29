"""The clustering service and CLI: load, cluster, persist, reference; never act."""

import asyncio
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import func, select

from apps.immune_engine.clustering import ClusterInputTooLargeError, ClusterService
from packages.clustering import ClusteringParameters
from packages.database import Database
from packages.database.models import ClusterRunRecord
from packages.database.repositories import ThreatRepository
from packages.threats import ThreatCreate
from tests.integration.database.cluster_support import campaigns

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[3]
ANCHOR = datetime.now(UTC)
START, END = ANCHOR - timedelta(days=1), ANCHOR + timedelta(days=1)


async def runs(database: Database) -> int:
    async with database.session() as session:
        return int(await session.scalar(select(func.count()).select_from(ClusterRunRecord)) or 0)


async def test_a_run_clusters_persists_and_references_threats_idempotently(
    migrated_database: Database,
) -> None:
    stored = await campaigns(migrated_database)
    async with migrated_database.transaction() as session:
        threat = await ThreatRepository(session).create(
            ThreatCreate.model_validate(
                {
                    "first_event_id": stored["brute_force"][0].event_id,
                    "threat_type": "brute_force",
                    "severity": "medium",
                    "anomaly_score": 0.9,
                    "confidence": 0.6,
                }
            )
        )
    service = ClusterService(migrated_database, ClusteringParameters(), max_items=100)

    report = await service.run(window_start=START, window_end=END)
    again = await service.run(window_start=START, window_end=END)

    assert (report.stored, again.stored) == (True, False)
    assert again.run_id == report.run_id
    assert (report.input_count, report.noise_count, len(report.clusters)) == (13, 1, 2)
    assert report.assigned_threats == 1
    assert again.assigned_threats == 0
    assert all(cluster.stability is not None for cluster in report.clusters)
    summary = report.to_json()
    assert summary["cluster_count"] == 2
    assert json.loads(json.dumps(summary)) == summary
    async with migrated_database.session() as session:
        referenced = await ThreatRepository(session).find(threat.id)
    assert referenced is not None
    assert referenced.cluster_id in {cluster.id for cluster in report.clusters}
    assert (referenced.status, referenced.severity, referenced.known_threat) == (
        threat.status,
        threat.severity,
        threat.known_threat,
    )
    assert await runs(migrated_database) == 1


async def test_an_oversized_window_is_refused_without_writing(migrated_database: Database) -> None:
    await campaigns(migrated_database)
    service = ClusterService(migrated_database, ClusteringParameters(), max_items=12)

    with pytest.raises(ClusterInputTooLargeError):
        await service.run(window_start=START, window_end=END)

    assert await runs(migrated_database) == 0


async def test_threat_references_can_be_switched_off(migrated_database: Database) -> None:
    stored = await campaigns(migrated_database)
    async with migrated_database.transaction() as session:
        threat = await ThreatRepository(session).create(
            ThreatCreate.model_validate(
                {
                    "first_event_id": stored["port_scan"][0].event_id,
                    "threat_type": "port_scan",
                    "severity": "low",
                    "anomaly_score": 0.9,
                    "confidence": 0.6,
                }
            )
        )
    service = ClusterService(
        migrated_database, ClusteringParameters(), max_items=100, assign_threats=False
    )

    report = await service.run(window_start=START, window_end=END)

    assert report.assigned_threats == 0
    async with migrated_database.session() as session:
        unchanged = await ThreatRepository(session).find(threat.id)
    assert unchanged == threat


def test_max_items_must_allow_a_cluster() -> None:
    with pytest.raises(ValueError, match="max_items"):
        ClusterService(None, ClusteringParameters(min_samples=5), max_items=4)  # type: ignore[arg-type]


async def cli(tmp_path: Path, *arguments: str) -> tuple[int, str]:
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "apps.immune_engine",
        *arguments,
        cwd=tmp_path,  # no developer .env
        env={
            **os.environ,
            "PYTHONPATH": str(ROOT),
            "APP_ENV": "test",
            "LOG_LEVEL": "WARNING",
            "SUPABASE_DB_URL": os.environ["TEST_DATABASE_URL"],
        },
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    output, _ = await process.communicate()
    return int(process.returncode or 0), output.decode()


async def test_the_cli_runs_one_window_and_reports_json(
    migrated_database: Database, tmp_path: Path
) -> None:
    await campaigns(migrated_database)
    report_file = tmp_path / "clusters.json"

    code, output = await cli(
        tmp_path,
        "cluster",
        "--since",
        START.isoformat(),
        "--until",
        END.isoformat(),
        "--report",
        str(report_file),
    )

    assert code == 0
    summary = json.loads(output)
    assert summary == json.loads(report_file.read_text(encoding="utf-8"))
    assert (summary["stored"], summary["input_count"], summary["cluster_count"]) == (True, 13, 2)
    assert "member" not in output  # no member identities in the operator summary
    assert await runs(migrated_database) == 1


async def test_the_cli_refuses_times_without_an_offset(tmp_path: Path) -> None:
    code, _ = await cli(tmp_path, "cluster", "--since", "2026-09-27T00:00:00")
    assert code == 2
