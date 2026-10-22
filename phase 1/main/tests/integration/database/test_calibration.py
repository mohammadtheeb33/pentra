"""Labels, calibrations and the eligibility record against a real PostgreSQL."""

import random
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError

from ml.evaluation.calibration import compute_calibration
from packages.calibration import (
    UNIT_CALIBRATION_VERSION,
    CalibrationResult,
    CalibrationTargets,
    EventLabel,
    LabelledScore,
    calibrate,
)
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    DetectionCalibrationRecord,
    EventLabelRecord,
)
from packages.database.repositories import (
    CalibrationRepository,
    CalibrationStateError,
    FeatureVectorRepository,
    LabelImportError,
    LabelRepository,
    SecurityEventRepository,
)
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.events.canonical import parse_canonical_event
from packages.fusion.contracts import contribution
from packages.fusion.engine import fuse
from tests.integration.database.cluster_support import feature_vector
from tests.unit.clustering.samples import brute_force
from tests.unit.events.canonical.samples import authentication
from tests.unit.fusion.helpers import policy, results, version

pytestmark = pytest.mark.integration
NOW = datetime(2026, 1, 5, 12, tzinfo=UTC)


async def stored_events(database: Database, host: str, count: int) -> list[UUID]:
    events = [
        parse_canonical_event(
            authentication(
                host_id=host,
                timestamp=(NOW + timedelta(seconds=index)).isoformat(),
                received_at=(NOW + timedelta(seconds=index)).isoformat(),
            )
        )
        for index in range(count)
    ]
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch(events)
    return [event.event_id for event in events]


def label(event_id: UUID, host: str, value: str = "benign", ref: str = "run-1") -> EventLabel:
    return EventLabel.model_validate(
        {
            "event_id": event_id,
            "host_id": host,
            "label": value,
            "scenario": "benign" if value == "benign" else "brute_force",
            "source": "lab_scenario",
            "source_ref": ref,
        }
    )


async def import_labels(database: Database, labels: list[EventLabel]) -> Any:  # noqa: ANN401
    async with database.transaction() as session:
        return await LabelRepository(session).import_labels(labels, labelled_by="it-operator")


async def label_count(database: Database) -> int:
    async with database.session() as session:
        return len(list((await session.execute(select(EventLabelRecord))).scalars()))


# -------------------------------------------------------------------------- labels


async def test_labels_are_imported_and_a_repeat_changes_nothing(
    migrated_database: Database,
) -> None:
    ids = await stored_events(migrated_database, "web-1", 3)
    labels = [label(event_id, "web-1") for event_id in ids]

    first = await import_labels(migrated_database, labels)
    again = await import_labels(migrated_database, labels)

    assert (first.inserted, first.unchanged) == (3, 0)
    assert (again.inserted, again.unchanged) == (0, 3)
    assert await label_count(migrated_database) == 3


@pytest.mark.parametrize("fault", ["missing_event", "other_host", "conflict", "duplicate"])
async def test_a_faulty_import_writes_nothing(migrated_database: Database, fault: str) -> None:
    ids = await stored_events(migrated_database, "web-1", 3)
    await import_labels(migrated_database, [label(ids[0], "web-1")])
    batch = [label(ids[1], "web-1"), label(ids[2], "web-1")]
    if fault == "missing_event":
        batch.append(label(uuid4(), "web-1"))
    elif fault == "other_host":
        batch.append(label(ids[0], "web-2"))
    elif fault == "conflict":
        batch.append(label(ids[0], "web-1", "malicious"))
    else:
        batch.append(label(ids[1], "web-1"))

    with pytest.raises(LabelImportError):
        await import_labels(migrated_database, batch)

    assert await label_count(migrated_database) == 1


async def test_a_label_can_never_be_rewritten(migrated_database: Database) -> None:
    [event_id] = await stored_events(migrated_database, "web-1", 1)
    await import_labels(migrated_database, [label(event_id, "web-1")])

    with pytest.raises(DBAPIError, match="append-only"):
        async with migrated_database.transaction() as session:
            await session.execute(update(EventLabelRecord).values(label="malicious"))


# -------------------------------------------------------------------- calibrations


def measurement(seed: int = 1, *, environment: str = "lab") -> CalibrationResult:
    rng = random.Random(seed)
    samples = [
        LabelledScore(event_id=uuid4(), score=rng.uniform(0, 0.6), label="benign")
        for _ in range(800)
    ] + [
        LabelledScore(event_id=uuid4(), score=rng.uniform(0.6, 1), label="malicious")
        for _ in range(80)
    ]
    return calibrate(
        samples,
        CalibrationTargets(),
        fusion_version="fusion-it:abc",
        model_versions={"isolation_forest": {"name": "if", "version": "1"}},
        environment=environment,  # type: ignore[arg-type]
        label_sources=[("lab_scenario", f"run-{seed}")],
    )


async def store(database: Database, result: CalibrationResult) -> bool:
    async with database.transaction() as session:
        return await CalibrationRepository(session).store(result, created_by="it")


async def approve(database: Database, calibration_id: UUID) -> UUID | None:
    async with database.transaction() as session:
        return await CalibrationRepository(session).approve(
            calibration_id, actor="it-operator", reason="Reviewed lab calibration", now=NOW
        )


async def approved(database: Database) -> DetectionCalibrationRecord | None:
    async with database.session() as session:
        return await CalibrationRepository(session).approved("fusion-it:abc", "lab")


async def test_a_measurement_is_stored_once_as_a_candidate(migrated_database: Database) -> None:
    result = measurement()

    assert await store(migrated_database, result) is True
    assert await store(migrated_database, result) is False
    assert await approved(migrated_database) is None


async def test_approving_retires_the_previous_calibration(migrated_database: Database) -> None:
    first, second = measurement(1), measurement(2)
    await store(migrated_database, first)
    await store(migrated_database, second)

    assert await approve(migrated_database, first.id) is None
    assert await approve(migrated_database, second.id) == first.id

    current = await approved(migrated_database)
    assert current is not None
    assert current.id == second.id
    assert current.tiers["block"]["threshold"] == second.tiers["block"].threshold
    async with migrated_database.session() as session:
        old = await session.get(DetectionCalibrationRecord, first.id)
    assert old is not None
    assert (old.status, old.retired_at) == ("retired", NOW)


async def test_a_lab_calibration_is_not_a_production_one(migrated_database: Database) -> None:
    result = measurement()
    await store(migrated_database, result)
    await approve(migrated_database, result.id)

    async with migrated_database.session() as session:
        repository = CalibrationRepository(session)
        assert await repository.approved("fusion-it:abc", "production") is None


async def test_only_a_candidate_can_be_approved(migrated_database: Database) -> None:
    result = measurement()
    await store(migrated_database, result)
    async with migrated_database.transaction() as session:
        await CalibrationRepository(session).retire(result.id, now=NOW)

    with pytest.raises(CalibrationStateError):
        await approve(migrated_database, result.id)
    with pytest.raises(CalibrationStateError):
        await approve(migrated_database, uuid4())


async def test_measurements_and_approvals_are_sealed(migrated_database: Database) -> None:
    result = measurement()
    await store(migrated_database, result)
    await approve(migrated_database, result.id)
    table = DetectionCalibrationRecord

    with pytest.raises(DBAPIError, match="immutable"):
        async with migrated_database.transaction() as session:
            await session.execute(update(table).values(tiers={}))
    with pytest.raises(DBAPIError, match="cannot move"):
        async with migrated_database.transaction() as session:
            await session.execute(update(table).values(status="candidate"))
    with pytest.raises(DBAPIError, match="approval cannot change"):
        async with migrated_database.transaction() as session:
            await session.execute(update(table).values(approved_by="someone-else"))


async def test_two_approved_calibrations_cannot_coexist(migrated_database: Database) -> None:
    first, second = measurement(1), measurement(2)
    await store(migrated_database, first)
    await store(migrated_database, second)
    await approve(migrated_database, first.id)

    with pytest.raises(IntegrityError):
        async with migrated_database.transaction() as session:
            await session.execute(
                update(DetectionCalibrationRecord)
                .where(DetectionCalibrationRecord.id == second.id)
                .values(status="approved", approved_by="x", approved_at=NOW)
            )


async def test_an_operator_calibration_counts_each_host_hour_once(
    migrated_database: Database,
) -> None:
    """ADIS-P7-001: labelled results of one host within one UTC hour are one unit."""
    plan = [
        ("web-1", NOW, 0.2, "benign"),
        ("web-1", NOW + timedelta(minutes=5), 0.3, "benign"),
        ("web-1", NOW + timedelta(minutes=50), 0.25, "benign"),  # still 12:xx
        ("web-1", NOW + timedelta(minutes=70), 0.1, "benign"),  # 13:xx, a second unit
        ("web-2", NOW, 0.2, "benign"),
        ("web-3", NOW, 0.9, "malicious"),
    ]
    registry = {"isolation_forest": uuid4(), "autoencoder": uuid4()}  # one deployment
    stored: list[tuple[UUID, str, datetime]] = []
    for host, at, score, value in plan:
        event = parse_canonical_event(
            authentication(host_id=host, timestamp=at.isoformat(), received_at=at.isoformat())
        )
        vector = feature_vector(event.event_id, host, at, brute_force(random.Random(len(stored))))
        async with migrated_database.transaction() as session:
            await SecurityEventRepository(session).store_events_batch([event])
            await FeatureVectorRepository(session).store_vectors([vector])
        contributions = {}
        for name, detected in results(vector, (score, score, score)).items():
            if name in registry:
                detected = detected.model_copy(update={"registry_version_id": registry[name]})
            contributions[name] = contribution(
                name, detected, vector, expected_version=version(detected)
            )
        async with migrated_database.transaction() as session:
            await AnomalyResultRepository(session).store(
                fuse(vector, contributions, policy()), producer="it", trace_id="c" * 32
            )
        await import_labels(migrated_database, [label(event.event_id, host, value)])
        stored.append((event.event_id, host, at))
    async with migrated_database.session() as session:
        fusion_version = (
            await session.execute(select(AnomalyResultRecord.fusion_version).limit(1))
        ).scalar_one()
        rows = await CalibrationRepository(session).labelled_anomalies(fusion_version)

    assert {(row.event_id, row.host_id, row.observed_at) for row in rows} == set(stored)

    calibration = await compute_calibration(
        migrated_database,
        fusion_version=fusion_version,
        environment="lab",
        targets=CalibrationTargets(),
        created_by="it-operator",
    )

    result = calibration.result
    assert calibration.created
    assert result.calibration_version == UNIT_CALIBRATION_VERSION
    assert (result.benign_count, result.malicious_count) == (5, 1)
    assert {tier.benign_units for tier in result.tiers.values()} == {3}
    async with migrated_database.session() as session:
        record = await session.get(DetectionCalibrationRecord, result.id)
    assert record is not None
    assert record.calibration_version == UNIT_CALIBRATION_VERSION
    assert (
        CalibrationResult.model_validate({**result.model_dump(), "tiers": record.tiers}).tiers
        == result.tiers
    )


# ------------------------------------------------------------ eligibility record


@pytest.mark.parametrize(
    ("eligible", "blockers", "decision", "calibrated"),
    [
        (True, '["DEGRADED_DETECTION"]', "block", True),  # eligible despite a blocker
        (False, "[]", "block", True),  # an unblocked active response must be eligible
        (True, "[]", "alert", True),  # a passive decision is never eligible
        (True, "[]", "block", False),  # eligible without a calibration
    ],
)
async def test_the_eligibility_record_refuses_inconsistent_verdicts(
    migrated_database: Database, eligible: bool, blockers: str, decision: str, calibrated: bool
) -> None:
    result = measurement()
    await store(migrated_database, result)
    # The CHECK fires before the foreign keys, so the message names it.
    with pytest.raises(IntegrityError, match="ck_execution_eligibility_eligible"):
        async with migrated_database.transaction() as session:
            await session.execute(
                text(
                    "INSERT INTO adis.execution_eligibility (decision_id, anomaly_result_id, "
                    "host_id, decision, eligible, blockers, calibration_id, assessment_version, "
                    "evidence) VALUES (:d, :a, 'web-1', :decision, :eligible, "
                    "CAST(:blockers AS jsonb), :calibration, 'eligibility-v1', '{}')"
                ).bindparams(
                    d=uuid4(),
                    a=uuid4(),
                    decision=decision,
                    eligible=eligible,
                    blockers=blockers,
                    calibration=result.id if calibrated else None,
                )
            )
