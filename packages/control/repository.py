"""Database access of the control plane: jobs, network profiles, worker heartbeats.

Jobs move ``queued → running → succeeded | failed | cancelled``; a queued job may also be
cancelled directly. The database guard (``guard_control_jobs``) keeps the request columns
immutable and finished jobs final, so these methods only move execution state forward.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database.ids import uuid7
from packages.database.models import (
    ControlJobRecord,
    ControlWorkerRecord,
    NetworkProfileRecord,
)
from packages.database.models.control import MAX_JOB_LOG
from packages.database.repositories.audit import AuditRepository
from packages.security.audit import AuditEntry, AuditEventType, AuditResourceType
from packages.security.authorization import SYSTEM_ACTOR_PREFIX


class ControlError(Exception):
    """A control-plane request that cannot be honored in the record's current state."""


class ControlRepository:
    """Control-plane reads and writes within the caller's session and transaction."""

    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    # --- jobs ---------------------------------------------------------------------

    async def enqueue(
        self,
        *,
        kind: str,
        params: dict[str, Any],
        requested_by: str,
        reason: str,
        workspace_id: UUID | None = None,
    ) -> ControlJobRecord:
        """Record a validated request; the worker picks it up.

        ``workspace_id`` is the workspace of the network a sensor job acts on; platform
        jobs (training, models, services) have none.
        """
        job = ControlJobRecord(
            id=uuid7(),
            kind=kind,
            params=params,
            requested_by=requested_by,
            reason=reason,
            workspace_id=workspace_id,
        )
        self.session.add(job)
        await self.session.flush()
        return job

    async def get(self, job_id: UUID) -> ControlJobRecord | None:
        """One job, or ``None``."""
        return await self.session.get(ControlJobRecord, job_id)

    async def request_cancel(self, job_id: UUID) -> ControlJobRecord:
        """Cancel a queued job now; ask the worker to stop a running one.

        Raises:
            ControlError: Unknown or already finished job.
        """
        job = await self.session.get(ControlJobRecord, job_id, with_for_update=True)
        if job is None:
            raise ControlError("job not found")
        if job.status == "queued":
            job.status = "cancelled"
            job.finished_at = await self._now()
            job.error = "cancelled before it started"
        elif job.status == "running":
            job.cancel_requested_at = await self._now()
        else:
            raise ControlError(f"job already {job.status}")
        await self.session.flush()
        return job

    async def claim_next(self, worker_id: str) -> ControlJobRecord | None:
        """Take the oldest queued job; concurrent workers never take the same one."""
        job = await self.session.scalar(
            select(ControlJobRecord)
            .where(ControlJobRecord.status == "queued")
            .order_by(ControlJobRecord.created_at, ControlJobRecord.id)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if job is None:
            return None
        job.status = "running"
        job.worker_id = worker_id
        job.started_at = await self._now()
        await self.session.flush()
        return job

    async def append_log(self, job_id: UUID, chunk: str) -> None:
        """Append process output, keeping the newest ``MAX_JOB_LOG`` characters."""
        if not chunk:
            return
        await self.session.execute(
            update(ControlJobRecord)
            .where(ControlJobRecord.id == job_id)
            .values(log=func.right(ControlJobRecord.log + chunk, MAX_JOB_LOG))
        )

    async def cancel_requested(self, job_id: UUID) -> bool:
        """Whether an operator asked to stop this running job."""
        value = await self.session.scalar(
            select(ControlJobRecord.cancel_requested_at).where(ControlJobRecord.id == job_id)
        )
        return value is not None

    async def finish(
        self,
        job_id: UUID,
        *,
        status: str,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        """Record the outcome of a running job."""
        if status not in {"succeeded", "failed", "cancelled"}:
            raise ControlError(f"not a final status: {status}")
        await self.session.execute(
            update(ControlJobRecord)
            .where(ControlJobRecord.id == job_id, ControlJobRecord.status == "running")
            .values(
                status=status,
                result=result,
                error=error[:500] if error else None,
                finished_at=func.now(),
            )
        )

    async def fail_abandoned(self, worker_id: str) -> int:
        """Fail jobs a previous run of this worker left running (it died mid-job)."""
        result = await self.session.execute(
            update(ControlJobRecord)
            .where(ControlJobRecord.status == "running", ControlJobRecord.worker_id == worker_id)
            .values(
                status="failed",
                error="the control worker restarted while this job ran",
                finished_at=func.now(),
            )
        )
        return int(getattr(result, "rowcount", 0) or 0)

    # --- network profiles ---------------------------------------------------------

    async def create_profile(
        self,
        *,
        workspace_id: UUID,
        agent_id: UUID,
        name: str,
        description: str,
        source_kind: str,
        cidrs: list[str],
        settings: dict[str, Any],
        authorized_by: str,
        authorization_note: str,
        scope_mode: str = "host",
    ) -> NetworkProfileRecord:
        """Register a monitored network in a workspace, with its sensor's agent identity.

        Raises:
            ControlError: The name is taken in that workspace.
        """
        taken = await self.session.scalar(
            select(NetworkProfileRecord.id).where(
                NetworkProfileRecord.workspace_id == workspace_id,
                NetworkProfileRecord.name == name,
            )
        )
        if taken is not None:
            raise ControlError(f"a network named {name!r} already exists")
        profile = NetworkProfileRecord(
            id=uuid7(),
            workspace_id=workspace_id,
            agent_id=agent_id,
            name=name,
            description=description,
            source_kind=source_kind,
            cidrs=cidrs,
            settings=settings,
            authorized_by=authorized_by,
            authorization_note=authorization_note,
            scope_mode=scope_mode,
        )
        self.session.add(profile)
        await self.session.flush()
        return profile

    async def profile(self, profile_id: UUID) -> NetworkProfileRecord | None:
        """One profile, or ``None``."""
        return await self.session.get(NetworkProfileRecord, profile_id)

    async def set_profile_status(self, profile_id: UUID, status: str) -> NetworkProfileRecord:
        """Archive or reactivate a profile (profiles are never deleted).

        Raises:
            ControlError: Unknown profile.
        """
        profile = await self.session.get(NetworkProfileRecord, profile_id, with_for_update=True)
        if profile is None:
            raise ControlError("network not found")
        profile.status = status
        profile.updated_at = await self._now()
        await self.session.flush()
        return profile

    # --- workers ------------------------------------------------------------------

    async def heartbeat(
        self, *, worker_id: str, hostname: str, started_at: datetime, report: dict[str, Any]
    ) -> None:
        """Upsert this worker's heartbeat and host report."""
        now = await self._now()
        worker = await self.session.get(ControlWorkerRecord, worker_id)
        if worker is None:
            self.session.add(
                ControlWorkerRecord(
                    worker_id=worker_id,
                    hostname=hostname,
                    started_at=started_at,
                    heartbeat_at=now,
                    report=report,
                )
            )
        else:
            worker.hostname = hostname
            worker.started_at = started_at
            worker.heartbeat_at = now
            worker.report = report
        await self.session.flush()

    # --- audit --------------------------------------------------------------------

    async def audit(
        self,
        *,
        event_type: AuditEventType,
        actor_id: str,
        resource_type: AuditResourceType,
        resource_id: UUID,
        after_state: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Append to the shared audit journal, in the same transaction as the change."""
        system = actor_id.startswith(SYSTEM_ACTOR_PREFIX)
        await AuditRepository(self.session).append(
            AuditEntry(
                event_type=event_type,
                actor_type="system" if system else "operator",
                actor_id=actor_id,
                resource_type=resource_type,
                resource_id=str(resource_id),
                after_state=after_state,
                metadata=metadata or {},
            )
        )

    async def _now(self) -> datetime:
        value: datetime = (await self.session.execute(text("SELECT now()"))).scalar_one()
        return value
