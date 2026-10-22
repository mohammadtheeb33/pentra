"""Threat fingerprints in PostgreSQL: computed from the opening anomaly, stored once.

Covers idempotent and concurrent creation, traceability (which threats share a
behavior), the database's own refusals (uniqueness, CHECKs, append-only), malformed
stored evidence, unsupported versions and what is (not) persisted.
"""

import asyncio
import json
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError, IntegrityError

from packages.database import Database
from packages.database.models import ThreatFingerprintRecord
from packages.database.repositories import (
    ImmuneMemoryRepository,
    ThreatRepository,
    fingerprint_row_id,
)
from packages.immune_memory import FingerprintInputError, UnsupportedFingerprintVersionError
from packages.threats import ThreatCreate, ThreatSeverity
from tests.integration.immune_memory.support import (
    OTHER_BEHAVIOR,
    engine_threat,
    open_threat,
    store_behavior,
)
from tests.unit.events.canonical.samples import network

pytestmark = pytest.mark.integration


async def rows(database: Database) -> int:
    async with database.session() as session:
        return int(
            (
                await session.execute(select(func.count()).select_from(ThreatFingerprintRecord))
            ).scalar_one()
        )


async def test_the_fingerprint_is_computed_once_from_the_opening_anomaly(
    migrated_database: Database,
) -> None:
    opened = await open_threat(migrated_database, host="web-1")
    expected = opened.behavior.expected()
    async with migrated_database.transaction() as session:
        first = await ImmuneMemoryRepository(session).ensure_fingerprint(opened.threat_id)
    async with migrated_database.transaction() as session:
        again = await ImmuneMemoryRepository(session).ensure_fingerprint(opened.threat_id)
    assert first is not None
    assert again is not None
    assert (first.created, again.created) == (True, False)
    assert first.fingerprint == again.fingerprint == expected.fingerprint
    assert first.id == again.id == fingerprint_row_id(opened.threat_id, "behavior", 1)
    assert first.source_anomaly_result_id == opened.behavior.anomaly_id
    assert dict(again.normalized_input) == expected.input
    assert await rows(migrated_database) == 1


async def test_the_immune_engine_opening_gives_the_same_fingerprint(
    migrated_database: Database,
) -> None:
    opened = await engine_threat(migrated_database, host="web-2")
    async with migrated_database.transaction() as session:
        stored = await ImmuneMemoryRepository(session).ensure_fingerprint(opened.threat_id)
    assert stored is not None
    assert stored.fingerprint == opened.behavior.expected().fingerprint


async def test_equivalent_behavior_on_other_hosts_shares_a_traceable_fingerprint(
    migrated_database: Database,
) -> None:
    now = datetime.now(UTC)
    first = await open_threat(migrated_database, host="web-1", at=now - timedelta(days=3))
    second = await open_threat(
        migrated_database,
        host="db-9",
        at=now,
        src_ip="198.51.100.200",
        username="mallory",
        trace_id="4bf92f3577b34da6a3ce929d0e0e4736",
    )
    different = await open_threat(migrated_database, host="web-1", at=now, features=OTHER_BEHAVIOR)
    async with migrated_database.transaction() as session:
        repo = ImmuneMemoryRepository(session)
        stored = [
            await repo.ensure_fingerprint(threat.threat_id) for threat in (first, second, different)
        ]
    assert all(item is not None for item in stored)
    first_fp, second_fp, different_fp = (item.fingerprint for item in stored if item)
    assert first_fp == second_fp
    assert different_fp != first_fp
    async with migrated_database.session() as session:
        repo = ImmuneMemoryRepository(session)
        shared = await repo.threats_with(first_fp)
        alone = await repo.threats_with(different_fp)
    assert shared == [first.threat_id, second.threat_id]  # oldest first
    assert alone == [different.threat_id]


async def test_concurrent_creation_stores_one_row(migrated_database: Database) -> None:
    opened = await open_threat(migrated_database, host="web-3")

    async def ensure() -> tuple[bool, str]:
        async with migrated_database.transaction() as session:
            stored = await ImmuneMemoryRepository(session).ensure_fingerprint(opened.threat_id)
        assert stored is not None
        return stored.created, stored.fingerprint.value

    results = await asyncio.gather(*(ensure() for _ in range(8)))
    assert [created for created, _ in results].count(True) == 1
    assert {value for _, value in results} == {opened.behavior.expected().fingerprint.value}
    assert await rows(migrated_database) == 1


async def test_racing_first_creations_never_fail(migrated_database: Database) -> None:
    """ADIS-P45-001: racing first inserts converge on one row and never raise.

    The row id is derived from the threat and scheme, so two racing inserts collide on
    the primary key as well as on the unique scheme key; both must count as "already
    there". Repeated rounds make the narrow race window likely (it failed in about one
    run in five with a single round).
    """
    for round_ in range(20):
        opened = await open_threat(migrated_database, host=f"race-{round_}")

        async def ensure(threat: UUID = opened.threat_id) -> bool:
            async with migrated_database.transaction() as session:
                stored = await ImmuneMemoryRepository(session).ensure_fingerprint(threat)
            assert stored is not None
            return stored.created

        created = await asyncio.gather(*(ensure() for _ in range(8)))
        assert created.count(True) == 1
    assert await rows(migrated_database) == 20


async def test_a_threat_without_an_opening_anomaly_has_no_fingerprint(
    migrated_database: Database,
) -> None:
    behavior = await store_behavior(migrated_database, host="web-4")
    async with migrated_database.transaction() as session:
        threat = await ThreatRepository(session).create(
            ThreatCreate(
                first_event_id=behavior.event.event_id,
                threat_type="anomaly",
                severity=ThreatSeverity.LOW,
                anomaly_score=0.4,
                confidence=1.0,
            )
        )
        assert await ImmuneMemoryRepository(session).ensure_fingerprint(threat.id) is None
    assert await rows(migrated_database) == 0


async def test_malformed_stored_evidence_is_refused_and_nothing_is_stored(
    migrated_database: Database,
) -> None:
    opened = await open_threat(migrated_database, host="web-5")
    async with migrated_database.transaction() as session:
        await session.execute(
            text(
                "UPDATE adis.feature_vectors SET features = features - 'event_rate' WHERE id = :id"
            ),
            {"id": opened.behavior.vector.id},
        )
    async with migrated_database.transaction() as session:
        with pytest.raises(FingerprintInputError):
            await ImmuneMemoryRepository(session).ensure_fingerprint(opened.threat_id)
    assert await rows(migrated_database) == 0


async def test_an_unsupported_version_is_refused(migrated_database: Database) -> None:
    opened = await open_threat(migrated_database, host="web-6")
    async with migrated_database.transaction() as session:
        repo = ImmuneMemoryRepository(session)
        with pytest.raises(UnsupportedFingerprintVersionError):
            await repo.ensure_fingerprint(opened.threat_id, fingerprint_version=2)
        assert await repo.fingerprint(opened.threat_id, fingerprint_version=2) is None


async def test_scans_and_flows_are_fingerprinted_from_their_own_fields(
    migrated_database: Database,
) -> None:
    scanning = {"unique_destination_ports_5m": 300, "connection_count_5m": 900}
    opened = await open_threat(
        migrated_database,
        host="web-7",
        document=network,
        dst_port=4444,
        features={
            "failed_logins_1m": 0,
            "failed_logins_5m": 0,
            "successful_logins_5m": 0,
            "unique_source_ips_5m": 1,
            "connection_count_1m": 200,
            "bytes_sent_5m": 1,
            "bytes_received_5m": 1,
            "process_spawn_count_5m": 0,
            "unique_processes_5m": 0,
            "event_rate": 180.0,
            **scanning,
        },
    )
    async with migrated_database.transaction() as session:
        stored = await ImmuneMemoryRepository(session).ensure_fingerprint(opened.threat_id)
    assert stored is not None
    assert stored.normalized_input["destination_port"] == "varied"
    assert stored.normalized_input["auth_method"] is None
    assert stored.fingerprint == opened.behavior.expected().fingerprint


async def test_no_raw_telemetry_is_persisted(migrated_database: Database) -> None:
    opened = await open_threat(
        migrated_database,
        host="payroll-db-01",
        username="alice.secret.user",
        src_ip="203.0.113.77",
        metadata={"password": "hunter2"},
    )
    async with migrated_database.transaction() as session:
        await ImmuneMemoryRepository(session).ensure_fingerprint(opened.threat_id)
    async with migrated_database.session() as session:
        stored = (await session.execute(select(ThreatFingerprintRecord))).scalar_one()
    document = json.dumps(stored.normalized_input)
    for text_value in ("payroll-db-01", "alice.secret.user", "203.0.113.77", "hunter2"):
        assert text_value not in document


async def test_the_database_enforces_identity_format_and_immutability(
    migrated_database: Database,
) -> None:
    opened = await open_threat(migrated_database, host="web-8")
    async with migrated_database.transaction() as session:
        stored = await ImmuneMemoryRepository(session).ensure_fingerprint(opened.threat_id)
    assert stored is not None
    valid: dict[str, object] = {
        "threat_id": opened.threat_id,
        "fingerprint_type": "behavior",
        "fingerprint_version": 1,
        "fingerprint": "a" * 64,
        "source_anomaly_result_id": opened.behavior.anomaly_id,
        "normalized_input": {},
    }
    invalid: list[dict[str, object]] = [
        {},  # a second behavior/v1 fingerprint for the same threat
        {"fingerprint_type": "network_pattern"},
        {"fingerprint_version": 0},
        {"fingerprint": "A" * 64},
        {"fingerprint": "abc"},
        {"normalized_input": []},
        {"threat_id": uuid4()},
        {"source_anomaly_result_id": uuid4()},
    ]
    for change in invalid:
        with pytest.raises(IntegrityError):
            async with migrated_database.transaction() as session:
                await session.execute(
                    insert(ThreatFingerprintRecord).values(id=uuid4(), **{**valid, **change})
                )
    # Another version of the same threat is a separate identity.
    async with migrated_database.transaction() as session:
        await session.execute(
            insert(ThreatFingerprintRecord).values(
                id=uuid4(), **{**valid, "fingerprint_version": 2}
            )
        )
    changes: list[dict[str, object]] = [{"fingerprint": "b" * 64}, {"normalized_input": {"x": 1}}]
    for change in changes:
        with pytest.raises(DBAPIError, match="append-only"):
            async with migrated_database.transaction() as session:
                await session.execute(
                    update(ThreatFingerprintRecord)
                    .where(ThreatFingerprintRecord.id == stored.id)
                    .values(**change)
                )
    async with migrated_database.session() as session:
        indexes: set[str] = set(
            (
                await session.execute(
                    text(
                        "SELECT indexname FROM pg_indexes "
                        "WHERE schemaname = 'adis' AND tablename = 'threat_fingerprints'"
                    )
                )
            ).scalars()
        )
    assert indexes == {
        "pk_threat_fingerprints",
        "uq_threat_fingerprints_threat_scheme",
        "ix_threat_fingerprints_fingerprint",
    }
