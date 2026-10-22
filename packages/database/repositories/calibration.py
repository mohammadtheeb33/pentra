"""Persistence of ground-truth labels and detection calibrations; repositories never commit.

Labels are imported all or nothing: every event must be stored and belong to the stated
host, and a label that disagrees with an existing one is refused, never overwritten.
Calibrations are stored as candidates keyed by their content; approving one retires the
previously approved calibration of the same fusion version and environment in the same
transaction, under an advisory lock, so at most one is ever approved (also enforced by a
partial unique index).
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final
from uuid import UUID

from sqlalchemy import select, text, update
from sqlalchemy.dialects.postgresql import insert

from packages.calibration import CalibrationResult, EventLabel
from packages.database.models import (
    AnomalyResultRecord,
    DetectionCalibrationRecord,
    EventLabelRecord,
    SecurityEventRecord,
)
from packages.database.repository import Repository

MAX_LABELS_PER_IMPORT: Final = 50_000
MAX_SAMPLES: Final = 1_000_000


class LabelImportError(ValueError):
    """The labels cannot be imported; nothing was written. The message quotes no value."""


class CalibrationStateError(ValueError):
    """A calibration lifecycle change is not allowed (unknown id or wrong status)."""


@dataclass(frozen=True, slots=True)
class LabelImportResult:
    """What an import changed."""

    inserted: int
    unchanged: int


@dataclass(frozen=True, slots=True)
class LabelledAnomaly:
    """A final anomaly result of a labelled event (a calibration sample, before checks)."""

    event_id: UUID
    score: float
    model_versions: dict[str, Any]
    label: str
    source: str
    source_ref: str
    host_id: str
    observed_at: datetime


class LabelRepository(Repository[EventLabelRecord]):
    """Ground-truth labels of stored security events."""

    model = EventLabelRecord

    async def import_labels(
        self, labels: Sequence[EventLabel], *, labelled_by: str
    ) -> LabelImportResult:
        """Insert ``labels``; identical existing labels are counted as unchanged.

        Raises:
            LabelImportError: If an event is not stored, belongs to another host, repeats
                in the input, or already has a different label. Nothing is written.
        """
        if not 1 <= len(labels) <= MAX_LABELS_PER_IMPORT:
            raise LabelImportError(f"import between 1 and {MAX_LABELS_PER_IMPORT} labels at once")
        if len({label.event_id for label in labels}) != len(labels):
            raise LabelImportError("an event is labelled twice in the input")
        wanted = [label.event_id for label in labels]
        rows = (
            await self.session.execute(
                select(SecurityEventRecord.event_id, SecurityEventRecord.host_id).where(
                    SecurityEventRecord.event_id.in_(wanted)
                )
            )
        ).all()
        hosts = {row.event_id: row.host_id for row in rows}
        missing = sum(label.event_id not in hosts for label in labels)
        if missing:
            raise LabelImportError(f"{missing} labelled events are not stored")
        foreign = sum(hosts[label.event_id] != label.host_id for label in labels)
        if foreign:
            raise LabelImportError(f"{foreign} labels name another host than their event")
        existing = {
            row.event_id: row
            for row in (
                await self.session.execute(
                    select(EventLabelRecord).where(EventLabelRecord.event_id.in_(wanted))
                )
            ).scalars()
        }
        conflicts = sum(
            (row.label, row.scenario, row.source, row.source_ref)
            != (label.label, label.scenario, label.source, label.source_ref)
            for label in labels
            if (row := existing.get(label.event_id)) is not None
        )
        if conflicts:
            raise LabelImportError(f"{conflicts} events already carry a different label")
        new = [label for label in labels if label.event_id not in existing]
        if new:
            await self.session.execute(
                insert(EventLabelRecord)
                .values([{**label.model_dump(), "labelled_by": labelled_by} for label in new])
                .on_conflict_do_nothing(index_elements=["event_id"])
            )
        return LabelImportResult(inserted=len(new), unchanged=len(labels) - len(new))


class CalibrationRepository(Repository[DetectionCalibrationRecord]):
    """Calibration samples, candidates and their explicit approval."""

    model = DetectionCalibrationRecord

    async def labelled_anomalies(
        self,
        fusion_version: str,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
    ) -> list[LabelledAnomaly]:
        """Complete (non-degraded) final results of labelled events for a fusion version.

        Degraded results are fused from fewer detectors and are never executable, so they
        are not calibration samples. Each sample carries its labelled host and its event's
        occurrence time, which name its independence unit (``cp-fpr-v2``).
        """
        statement = (
            select(
                AnomalyResultRecord.event_id,
                AnomalyResultRecord.final_score,
                AnomalyResultRecord.model_versions,
                EventLabelRecord.label,
                EventLabelRecord.source,
                EventLabelRecord.source_ref,
                EventLabelRecord.host_id,
                SecurityEventRecord.timestamp,
            )
            .join(EventLabelRecord, EventLabelRecord.event_id == AnomalyResultRecord.event_id)
            .join(SecurityEventRecord, SecurityEventRecord.event_id == AnomalyResultRecord.event_id)
            .where(
                AnomalyResultRecord.fusion_version == fusion_version,
                AnomalyResultRecord.degraded.is_(False),
            )
            .order_by(AnomalyResultRecord.event_id)
            .limit(MAX_SAMPLES + 1)
        )
        if since is not None:
            statement = statement.where(AnomalyResultRecord.created_at >= since)
        if until is not None:
            statement = statement.where(AnomalyResultRecord.created_at < until)
        rows = (await self.session.execute(statement)).all()
        if len(rows) > MAX_SAMPLES:
            raise ValueError(f"more than {MAX_SAMPLES} samples; narrow the time range")
        return [
            LabelledAnomaly(
                event_id=row.event_id,
                score=float(row.final_score),
                model_versions=dict(row.model_versions),
                label=row.label,
                source=row.source,
                source_ref=row.source_ref,
                host_id=row.host_id,
                observed_at=row.timestamp,
            )
            for row in rows
        ]

    async def store(self, result: CalibrationResult, *, created_by: str) -> bool:
        """Store a candidate; ``False`` if the same measurement is already stored."""
        inserted = (
            await self.session.execute(
                insert(DetectionCalibrationRecord)
                .values(
                    id=result.id,
                    fusion_version=result.fusion_version,
                    model_versions=result.model_versions,
                    environment=result.environment,
                    calibration_version=result.calibration_version,
                    label_sources=[list(item) for item in result.label_sources],
                    dataset_sha256=result.dataset_sha256,
                    benign_count=result.benign_count,
                    malicious_count=result.malicious_count,
                    targets=result.targets.model_dump(mode="json"),
                    tiers={
                        tier: value.model_dump(mode="json") for tier, value in result.tiers.items()
                    },
                    status="candidate",
                    created_by=created_by,
                )
                .on_conflict_do_nothing(index_elements=["id"])
                .returning(DetectionCalibrationRecord.id)
            )
        ).scalar_one_or_none()
        return inserted is not None

    async def approve(
        self, calibration_id: UUID, *, actor: str, reason: str, now: datetime
    ) -> UUID | None:
        """Approve a candidate; returns the id of the calibration it retired, if any.

        Raises:
            CalibrationStateError: Unknown id, or not a candidate.
        """
        target = await self._locked(calibration_id)
        if target.status != "candidate":
            raise CalibrationStateError("only a candidate calibration can be approved")
        await self.session.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"),
            {"key": f"adis.calibration:{target.fusion_version}:{target.environment}"},
        )
        previous = (
            await self.session.execute(
                select(DetectionCalibrationRecord.id)
                .where(
                    DetectionCalibrationRecord.fusion_version == target.fusion_version,
                    DetectionCalibrationRecord.environment == target.environment,
                    DetectionCalibrationRecord.status == "approved",
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if previous is not None:
            await self.session.execute(
                update(DetectionCalibrationRecord)
                .where(DetectionCalibrationRecord.id == previous)
                .values(status="retired", retired_at=now)
            )
        await self.session.execute(
            update(DetectionCalibrationRecord)
            .where(DetectionCalibrationRecord.id == calibration_id)
            .values(status="approved", approved_by=actor, approved_at=now, approval_reason=reason)
        )
        return previous

    async def retire(self, calibration_id: UUID, *, now: datetime) -> None:
        """Retire a candidate or an approved calibration.

        Raises:
            CalibrationStateError: Unknown id, or already retired.
        """
        target = await self._locked(calibration_id)
        if target.status == "retired":
            raise CalibrationStateError("the calibration is already retired")
        await self.session.execute(
            update(DetectionCalibrationRecord)
            .where(DetectionCalibrationRecord.id == calibration_id)
            .values(status="retired", retired_at=now)
        )

    async def approved(
        self, fusion_version: str, environment: str
    ) -> DetectionCalibrationRecord | None:
        """The approved calibration of a fusion version in an environment, if any."""
        return (
            await self.session.execute(
                select(DetectionCalibrationRecord).where(
                    DetectionCalibrationRecord.fusion_version == fusion_version,
                    DetectionCalibrationRecord.environment == environment,
                    DetectionCalibrationRecord.status == "approved",
                )
            )
        ).scalar_one_or_none()

    async def listing(self, *, limit: int = 50) -> list[DetectionCalibrationRecord]:
        """The most recent calibrations, newest first."""
        return list(
            (
                await self.session.execute(
                    select(DetectionCalibrationRecord)
                    .order_by(DetectionCalibrationRecord.created_at.desc())
                    .limit(limit)
                )
            ).scalars()
        )

    async def _locked(self, calibration_id: UUID) -> DetectionCalibrationRecord:
        row = (
            await self.session.execute(
                select(DetectionCalibrationRecord)
                .where(DetectionCalibrationRecord.id == calibration_id)
                .with_for_update()
            )
        ).scalar_one_or_none()
        if row is None:
            raise CalibrationStateError("no such calibration")
        return row
