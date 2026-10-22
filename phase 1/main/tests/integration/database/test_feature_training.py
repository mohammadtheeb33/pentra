"""Feature repository to real training, tested against disposable PostgreSQL/Supabase."""

import asyncio
import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import text

from ml.datasets.features import DatabaseFeatureSource
from ml.training.isolation_forest import train_from_source
from packages.database import Database
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.database.repositories.feature_vectors import FeatureCursor
from packages.detection.artifacts import LocalArtifactStore, load_model
from packages.detection.model import ForestParameters
from packages.events.canonical import AnyCanonicalEvent, parse_canonical_event
from packages.features import (
    EventFeatureVector,
    FeatureVectorError,
    ObservationPoint,
    extract_feature_vector,
)
from tests.unit.detection.samples import PLAN, sample
from tests.unit.events.canonical.samples import authentication

pytestmark = pytest.mark.integration


async def store_training_history(database: Database) -> list[EventFeatureVector]:
    """Persist Step 2.1/2.2-produced vectors together with their real source events."""
    events: list[AnyCanonicalEvent] = []
    for i in range(180):
        at = PLAN.since + timedelta(minutes=i)
        events.append(
            parse_canonical_event(
                authentication(
                    timestamp=at.isoformat(),
                    received_at=at.isoformat(),
                    host_id="training-host",
                    success=i % 3 == 0,
                    failure_reason=None if i % 3 == 0 else "invalid_credentials",
                )
            )
        )
    vectors = [
        EventFeatureVector.from_vector(
            event.event_id, extract_feature_vector(events, ObservationPoint.for_event(event))
        )
        for event in events
    ]
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
        await FeatureVectorRepository(session).store_vectors(vectors)
    return vectors


async def test_database_snapshot_reconstructs_canonical_vectors_and_trains(
    migrated_database: Database,
) -> None:
    expected = await store_training_history(migrated_database)
    source = DatabaseFeatureSource(migrated_database, page_size=17)
    actual = await source.load(
        since=PLAN.since, until=PLAN.test_until, feature_schema_version="1.0"
    )
    assert actual == expected
    result = await train_from_source(
        source,
        plan=PLAN,
        model_version="integration-v1",
        parameters=ForestParameters(n_estimators=8),
    )
    assert result.model.metadata.provenance.training_count == 90
    assert 0 <= result.model.score(actual[-1].to_vector()).anomaly_score <= 1


async def test_orphaned_vectors_fail_instead_of_guessing_known_at(
    migrated_database: Database,
) -> None:
    async with migrated_database.transaction() as session:
        await FeatureVectorRepository(session).store_vectors([sample(1)])
    with pytest.raises(FeatureVectorError, match="known_at unavailable"):
        await DatabaseFeatureSource(migrated_database).load(
            since=PLAN.since, until=PLAN.test_until, feature_schema_version="1.0"
        )


async def test_memory_bound_is_not_silent_truncation(migrated_database: Database) -> None:
    await store_training_history(migrated_database)
    with pytest.raises(ValueError, match="max_vectors"):
        await DatabaseFeatureSource(migrated_database, max_vectors=20, page_size=13).load(
            since=PLAN.since, until=PLAN.test_until, feature_schema_version="1.0"
        )


async def test_query_filters_schema_and_continues_at_cursor(migrated_database: Database) -> None:
    expected = await store_training_history(migrated_database)
    async with migrated_database.session() as session:
        repo = FeatureVectorRepository(session)
        assert (
            await repo.find_vectors(
                since=PLAN.since, until=PLAN.test_until, feature_schema_version="unknown"
            )
            == []
        )
        first = await repo.find_vectors(
            since=PLAN.since, until=PLAN.test_until, feature_schema_version="1.0", limit=10
        )
        second = await repo.find_vectors(
            since=PLAN.since,
            until=PLAN.test_until,
            feature_schema_version="1.0",
            limit=10,
            after=FeatureCursor(first[-1].window_end, first[-1].id),
        )
    assert first + second == expected[:20]


async def test_source_event_metadata_inconsistency_is_rejected(migrated_database: Database) -> None:
    await store_training_history(migrated_database)
    async with migrated_database.transaction() as session:
        await session.execute(text("UPDATE adis.feature_vectors SET host_id = 'incorrect-host'"))
    with pytest.raises(FeatureVectorError, match="disagrees"):
        await DatabaseFeatureSource(migrated_database).load(
            since=PLAN.since, until=PLAN.test_until, feature_schema_version="1.0"
        )


async def test_training_cli_publishes_a_loadable_model_and_separate_held_out_reports(
    migrated_database: Database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    vectors = await store_training_history(migrated_database)
    monkeypatch.setenv("MODEL_LOCAL_CACHE", str(tmp_path / "artifacts"))
    split = tmp_path / "split.json"
    split.write_text(PLAN.model_dump_json(), encoding="utf-8")
    report_path = tmp_path / "report.json"
    process = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "ml.training",
        "--local-only",
        "--split-plan",
        str(split),
        "--model-version",
        "cli-v1",
        "--report",
        str(report_path),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        await asyncio.wait_for(process.communicate(), timeout=60)
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    assert process.returncode == 0
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["validation"]["count"] == 40
    assert report["test"]["count"] == 40
    assert report["test"]["labeled"] is None
    model = await load_model(LocalArtifactStore(tmp_path / "artifacts"), "cli-v1")
    assert model.metadata.model_dump(mode="json") == report["metadata"]
    assert 0 <= model.score(vectors[-1].to_vector()).anomaly_score <= 1
