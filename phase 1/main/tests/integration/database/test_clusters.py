"""Clustering persistence against real PostgreSQL: inputs, snapshots, references, guards."""

import random
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from packages.clustering import ClusterExplanation, ClusteringParameters
from packages.clustering.engine import cluster_anomalies
from packages.database import Database
from packages.database.models import ClusterMemberRecord, ClusterRecord, ClusterRunRecord
from packages.database.repositories import ClusterRepository, ThreatRepository
from packages.threats import ThreatCreate, ThreatUpdate
from tests.integration.database.cluster_support import (
    StoredAnomaly,
    campaigns,
    insert_cluster,
    rescore,
    store_anomaly,
)
from tests.unit.clustering.samples import brute_force

pytestmark = pytest.mark.integration

PARAMETERS = ClusteringParameters(stability_rounds=0)
INSERT_MEMBER = (
    "INSERT INTO adis.cluster_members (cluster_id, anomaly_result_id, run_id, is_core, distance) "
    "VALUES (:cluster, :member, :run, false, 0)"
)


_ANCHOR = datetime.now(UTC)


def window() -> tuple[datetime, datetime]:
    """A fixed window around the detection time of results stored by these tests."""
    return _ANCHOR - timedelta(days=1), _ANCHOR + timedelta(days=1)


async def cluster_and_store(database: Database) -> tuple[UUID, dict[str, list[StoredAnomaly]]]:
    stored = await campaigns(database)
    start, end = window()
    async with database.transaction() as session:
        repository = ClusterRepository(session)
        points = await repository.load_points(
            window_start=start, window_end=end, min_anomaly_score=0.7, limit=100
        )
        run = cluster_anomalies(points, PARAMETERS, window_start=start, window_end=end)
        assert await repository.store_run(run)
    return run.id, stored


# --------------------------------------------------------------------------------- inputs


async def test_the_latest_anomalous_result_of_each_vector_is_loaded(
    migrated_database: Database,
) -> None:
    rng = random.Random(1)
    observed = datetime.now(UTC) - timedelta(hours=1)
    kept = await store_anomaly(migrated_database, host="a", at=observed, features=brute_force(rng))
    await store_anomaly(
        migrated_database, host="b", at=observed, features=brute_force(rng), scores=(0.2, 0.2, 0.2)
    )
    demoted = await store_anomaly(
        migrated_database, host="c", at=observed, features=brute_force(rng)
    )
    await rescore(migrated_database, demoted.vector, (0.2, 0.2, 0.2), revision="v2")
    promoted = await store_anomaly(
        migrated_database, host="d", at=observed, features=brute_force(rng), scores=(0.2, 0.2, 0.2)
    )
    promoted_id = await rescore(
        migrated_database, promoted.vector, (0.95, 0.95, 0.95), revision="v2"
    )
    start, end = window()

    async with migrated_database.session() as session:
        repository = ClusterRepository(session)
        points = await repository.load_points(
            window_start=start, window_end=end, min_anomaly_score=0.7, limit=100
        )
        capped = await repository.load_points(
            window_start=start, window_end=end, min_anomaly_score=0.7, limit=1
        )
        earlier = await repository.load_points(
            window_start=start - timedelta(days=1),
            window_end=start,
            min_anomaly_score=0.0,
            limit=100,
        )

    assert {point.anomaly_result_id for point in points} == {kept.anomaly_id, promoted_id}
    first = next(point for point in points if point.anomaly_result_id == kept.anomaly_id)
    features = kept.vector.features
    assert first.features == {name: features[name] for name in first.features}
    assert (first.host_id, first.observed_at) == ("a", kept.vector.window_end)
    assert "MULTI_MODEL_AGREEMENT" in first.reason_codes
    assert first.statistical_top_features == ()
    assert len(capped) == 1
    assert earlier == []


async def test_the_loader_needs_an_ordered_aware_window(migrated_database: Database) -> None:
    start, end = window()
    async with migrated_database.session() as session:
        repository = ClusterRepository(session)
        with pytest.raises(ValueError, match="before"):
            await repository.load_points(
                window_start=end, window_end=start, min_anomaly_score=0.7, limit=10
            )
        with pytest.raises(ValueError, match="timezone-aware"):
            await repository.load_points(
                window_start=start.replace(tzinfo=None),
                window_end=end,
                min_anomaly_score=0.7,
                limit=10,
            )


# ------------------------------------------------------------------------------ snapshots


async def test_a_run_is_stored_once_with_its_clusters_and_members(
    migrated_database: Database,
) -> None:
    run_id, stored = await cluster_and_store(migrated_database)
    start, end = window()

    async with migrated_database.transaction() as session:
        repository = ClusterRepository(session)
        points = await repository.load_points(
            window_start=start, window_end=end, min_anomaly_score=0.7, limit=100
        )
        again = cluster_anomalies(points, PARAMETERS, window_start=start, window_end=end)
        stored_again = await repository.store_run(again)
    async with migrated_database.session() as session:
        repository = ClusterRepository(session)
        run = await repository.find_run(run_id)
        clusters = await repository.clusters(run_id)
        members = {cluster.id: await repository.members(cluster.id) for cluster in clusters}
        lone = stored["lone"][0].anomaly_id
        lookup = await repository.clusters_for_anomalies(
            [stored["brute_force"][0].anomaly_id, lone]
        )
        runs = await repository.latest_runs()
        noise = await repository.noise(run_id)
        noise_runs = await repository.noise_runs(lone)
        clustered_noise_runs = await repository.noise_runs(stored["brute_force"][0].anomaly_id)

    assert stored_again is False  # same inputs, window and parameters: same run id
    assert again.id == run_id
    assert run is not None
    assert (run.input_count, run.clustered_count, run.noise_count, run.cluster_count) == (
        13,
        12,
        1,
        2,
    )
    assert run.parameters == PARAMETERS.model_dump(mode="json")
    assert [cluster.size for cluster in clusters] == [6, 6]
    for cluster in clusters:
        assert cluster.host_count == 3
        assert len(members[cluster.id]) == cluster.size
        assert sum(member.is_core for member in members[cluster.id]) == cluster.core_count
        explanation = ClusterExplanation.model_validate(cluster.explanation)
        assert "MULTI_HOST" in explanation.codes
    campaign_of = {a.anomaly_id: name for name, items in stored.items() for a in items}
    for cluster_members in members.values():
        assert len({campaign_of[m.anomaly_result_id] for m in cluster_members}) == 1
    assert [c.id for c in lookup[stored["brute_force"][0].anomaly_id]] != []
    assert lookup[lone] == []  # noise belongs to no cluster
    assert noise == [lone]  # ... and is recorded as noise of this run (ADIS-P3-008)
    assert noise_runs == [run_id]
    assert clustered_noise_runs == []
    assert [r.id for r in runs] == [run_id]


# ----------------------------------------------------------------------- threat references


async def open_threat(database: Database, anomaly: StoredAnomaly, **changes: object) -> UUID:
    async with database.transaction() as session:
        threat = await ThreatRepository(session).create(
            ThreatCreate.model_validate(
                {
                    "first_event_id": anomaly.event_id,
                    "threat_type": "anomaly",
                    "severity": "high",
                    "anomaly_score": 0.9,
                    "confidence": 0.7,
                    **changes,
                }
            )
        )
    return threat.id


async def test_threats_reference_the_cluster_holding_most_of_their_events(
    migrated_database: Database,
) -> None:
    stored = await campaigns(migrated_database)
    brute, ports, lone = stored["brute_force"], stored["port_scan"], stored["lone"][0]
    mixed = await open_threat(migrated_database, brute[0])
    async with migrated_database.transaction() as session:
        await ThreatRepository(session).add_events(
            mixed, [brute[1].event_id, brute[2].event_id, ports[0].event_id]
        )
    noise_only = await open_threat(migrated_database, lone)
    newer = await insert_cluster(
        migrated_database, window_end=datetime.now(UTC) + timedelta(days=1)
    )
    older = await insert_cluster(
        migrated_database, window_end=datetime.now(UTC) - timedelta(days=1)
    )
    kept = await open_threat(migrated_database, ports[1], cluster_id=newer)
    replaced = await open_threat(migrated_database, ports[2], cluster_id=older)
    start, end = window()

    async with migrated_database.transaction() as session:
        repository = ClusterRepository(session)
        points = await repository.load_points(
            window_start=start, window_end=end, min_anomaly_score=0.7, limit=100
        )
        run = cluster_anomalies(points, PARAMETERS, window_start=start, window_end=end)
        await repository.store_run(run)
        assigned = await repository.assign_threats(run.id)
        repeated = await repository.assign_threats(run.id)
        threats = ThreatRepository(session)
        after = {
            name: await threats.find(identity)
            for name, identity in (
                ("mixed", mixed),
                ("noise_only", noise_only),
                ("kept", kept),
                ("replaced", replaced),
            )
        }

    cluster_of = {member: cluster.id for cluster in run.clusters for member in cluster.member_ids}
    assert (assigned, repeated) == (2, 0)
    assert after["mixed"] is not None
    assert after["mixed"].cluster_id == cluster_of[brute[0].anomaly_id]  # 3 of its 4 events
    assert after["noise_only"] is not None
    assert after["noise_only"].cluster_id is None
    assert after["kept"] is not None
    assert after["kept"].cluster_id == newer  # a newer run's cluster is kept
    assert after["replaced"] is not None
    assert after["replaced"].cluster_id == cluster_of[ports[2].anomaly_id]
    for threat in after.values():
        assert threat is not None
        assert (threat.status, threat.severity, threat.known_threat) == ("open", "high", False)


async def test_an_analyst_can_clear_or_set_a_cluster_reference(migrated_database: Database) -> None:
    run_id, stored = await cluster_and_store(migrated_database)
    threat = await open_threat(migrated_database, stored["brute_force"][0])
    async with migrated_database.transaction() as session:
        [first, _] = await ClusterRepository(session).clusters(run_id)
        repository = ThreatRepository(session)
        pointed = await repository.update(
            threat, ThreatUpdate.model_validate({"cluster_id": str(first.id)})
        )
        cleared = await repository.update(threat, ThreatUpdate.model_validate({"cluster_id": None}))
    assert (pointed.cluster_id, cleared.cluster_id) == (first.id, None)


# --------------------------------------------------------------------------------- guards


async def _refused(database: Database, statement: str, **params: object) -> str:
    with pytest.raises((IntegrityError, DBAPIError)) as error:
        async with database.transaction() as session:
            await session.execute(text(statement), params)
    return str(error.value.orig)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE adis.cluster_runs SET noise_count = noise_count",
        "UPDATE adis.clusters SET radius = radius + 1",
        "UPDATE adis.cluster_members SET is_core = NOT is_core",
    ],
)
async def test_cluster_snapshots_are_immutable(migrated_database: Database, statement: str) -> None:
    await cluster_and_store(migrated_database)
    assert "immutable snapshots" in await _refused(migrated_database, statement)


async def test_an_anomaly_belongs_to_at_most_one_cluster_per_run(
    migrated_database: Database,
) -> None:
    run_id, stored = await cluster_and_store(migrated_database)
    async with migrated_database.session() as session:
        clusters = await ClusterRepository(session).clusters(run_id)
    member = stored["brute_force"][0].anomaly_id
    others = [
        cluster.id
        for cluster in clusters
        if member
        not in {m.anomaly_result_id for m in await _members(migrated_database, cluster.id)}
    ]
    elsewhere = await insert_cluster(migrated_database)

    assert "uq_cluster_members_run_id" in await _refused(
        migrated_database,
        INSERT_MEMBER,
        cluster=others[0],
        member=member,
        run=run_id,
    )
    assert "fk_cluster_members_cluster_id_clusters" in await _refused(
        migrated_database,
        INSERT_MEMBER,
        cluster=elsewhere,
        member=stored["lone"][0].anomaly_id,  # noise here, so no duplicate membership
        run=run_id,  # the cluster is of another run
    )


async def _members(database: Database, cluster_id: UUID) -> list[ClusterMemberRecord]:
    async with database.session() as session:
        return await ClusterRepository(session).members(cluster_id)


async def test_retention_removes_whole_runs_before_their_anomalies(
    migrated_database: Database,
) -> None:
    run_id, stored = await cluster_and_store(migrated_database)
    threat = await open_threat(migrated_database, stored["brute_force"][0])
    async with migrated_database.transaction() as session:
        await ClusterRepository(session).assign_threats(run_id)

    assert "fk_cluster_members_anomaly_result_id_anomaly_results" in await _refused(
        migrated_database,
        "DELETE FROM adis.anomaly_results WHERE id = :id",
        id=stored["brute_force"][0].anomaly_id,
    )
    async with migrated_database.transaction() as session:
        await session.execute(text("DELETE FROM adis.cluster_runs WHERE id = :id"), {"id": run_id})
    async with migrated_database.session() as session:
        assert await session.scalar(select(func.count()).select_from(ClusterRecord)) == 0
        assert await session.scalar(select(func.count()).select_from(ClusterMemberRecord)) == 0
        assert await session.scalar(select(func.count()).select_from(ClusterRunRecord)) == 0
        released = await ThreatRepository(session).find(threat)
    assert released is not None
    assert released.cluster_id is None  # ON DELETE SET NULL
