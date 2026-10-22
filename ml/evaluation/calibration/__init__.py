"""Detection calibration from labelled final anomalies (operator workflow, database I/O).

``compute`` reads the complete (non-degraded) final results of labelled events for one
fusion version, requires them to come from one exact set of detectors, measures each
response tier's threshold (``packages.calibration.calibrate``) and stores the result as a
candidate. Results of one host within one UTC hour are one independence unit, so the
false-positive bounds count units rather than correlated results (``cp-fpr-v2``).
``approve`` is the explicit operator step that lets the immune engine rely on it; it
retires the previously approved calibration of the same fusion version and environment.
Nothing here trains, tunes or activates a model.
"""

from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

from packages.calibration import (
    CalibrationEnvironment,
    CalibrationResult,
    CalibrationTargets,
    LabelledScore,
    LabelSource,
    calibrate,
    detector_identity,
)
from packages.calibration.contracts import canonical_json
from packages.database import Database
from packages.database.repositories import CalibrationRepository

_LABEL_SOURCES: dict[str, LabelSource] = {
    "lab_scenario": "lab_scenario",
    "analyst": "analyst",
    "dataset": "dataset",
}


class CalibrationInputError(ValueError):
    """The labelled results cannot be calibrated as asked (the message quotes no value)."""


@dataclass(frozen=True, slots=True)
class StoredCalibration:
    """A measured calibration and whether this call stored it."""

    result: CalibrationResult
    created: bool


def independence_unit(host_id: str, observed_at: datetime) -> str:
    """The independence unit of an observation: its host and UTC hour."""
    return f"{host_id}/{observed_at.astimezone(UTC):%Y-%m-%dT%H}"


async def compute_calibration(
    database: Database,
    *,
    fusion_version: str,
    environment: CalibrationEnvironment,
    targets: CalibrationTargets,
    created_by: str,
    since: datetime | None = None,
    until: datetime | None = None,
) -> StoredCalibration:
    """Measure and store a candidate calibration.

    Raises:
        CalibrationInputError: No labelled results, results from several detector sets, or
            labels that are not ``lab_scenario``/``analyst``/``dataset``.
    """
    async with database.session() as session:
        rows = await CalibrationRepository(session).labelled_anomalies(
            fusion_version, since=since, until=until
        )
    if not rows:
        raise CalibrationInputError("no complete final results of labelled events")
    identities = {canonical_json(detector_identity(row.model_versions)) for row in rows}
    if len(identities) != 1:
        raise CalibrationInputError(
            f"the labelled results come from {len(identities)} detector sets; "
            "narrow the time range to one model deployment"
        )
    sources: set[tuple[LabelSource, str]] = set()
    for row in rows:
        source = _LABEL_SOURCES.get(row.source)
        if source is None:
            raise CalibrationInputError("unknown label source")
        sources.add((source, row.source_ref))
    result = calibrate(
        [
            LabelledScore(
                event_id=row.event_id,
                score=row.score,
                label="malicious" if row.label == "malicious" else "benign",
                unit=independence_unit(row.host_id, row.observed_at),
            )
            for row in rows
        ],
        targets,
        fusion_version=fusion_version,
        model_versions=detector_identity(rows[0].model_versions),
        environment=environment,
        label_sources=sorted(sources),
    )
    async with database.transaction() as session:
        created = await CalibrationRepository(session).store(result, created_by=created_by)
    return StoredCalibration(result=result, created=created)


async def approve_calibration(
    database: Database, calibration_id: UUID, *, actor: str, reason: str
) -> UUID | None:
    """Approve a candidate; returns the calibration it retired, if any."""
    async with database.transaction() as session:
        return await CalibrationRepository(session).approve(
            calibration_id, actor=actor, reason=reason, now=datetime.now(UTC)
        )


async def retire_calibration(database: Database, calibration_id: UUID) -> None:
    """Retire a candidate or approved calibration."""
    async with database.transaction() as session:
        await CalibrationRepository(session).retire(calibration_id, now=datetime.now(UTC))
