"""The audit trail's repository: append and read, nothing else.

There is deliberately no update or delete method. The database refuses them as well
(triggers on ``adis.audit_log``), except a deletion by a retention job that sets
``adis.audit_retention = 'on'`` for its own transaction.
"""

from typing import Final
from uuid import UUID

from sqlalchemy import ColumnElement, select
from sqlalchemy.dialects.postgresql import insert

from packages.database.ids import uuid7
from packages.database.models import AuditLogRecord
from packages.database.repository import Repository
from packages.security.audit import AuditEntry

MAX_READ: Final = 10_000


class AuditRepository(Repository[AuditLogRecord]):
    """Appends audit entries and reads them back in insertion order."""

    model = AuditLogRecord

    async def append(self, entry: AuditEntry) -> UUID:
        """Insert ``entry`` (already redacted and bounded by its contract); returns its id."""
        identity = uuid7()
        await self.session.execute(
            insert(AuditLogRecord).values(
                id=identity,
                actor_type=entry.actor_type,
                actor_id=entry.actor_id,
                event_type=entry.event_type,
                resource_type=entry.resource_type,
                resource_id=entry.resource_id,
                request_id=entry.request_id,
                trace_id=entry.trace_id,
                threat_id=entry.threat_id,
                decision_id=entry.decision_id,
                response_id=entry.response_id,
                host_id=entry.host_id,
                before_state=entry.before_state,
                after_state=entry.after_state,
                event_metadata=entry.metadata,
                config_version=entry.config_version,
            )
        )
        return identity

    def add(self, entity: AuditLogRecord) -> AuditLogRecord:
        """Refused: entries are appended with :meth:`append`, which applies their contract."""
        raise PermissionError("append audit entries with AuditRepository.append")

    async def delete(self, entity: AuditLogRecord) -> None:
        """Refused: audit entries are never deleted by application code."""
        raise PermissionError("audit entries cannot be deleted")

    async def for_response(self, response_id: UUID, *, limit: int = 1_000) -> list[AuditLogRecord]:
        """Every entry about a response, in insertion order."""
        return await self._read(AuditLogRecord.response_id == response_id, limit=limit)

    async def for_trace(self, trace_id: str, *, limit: int = 1_000) -> list[AuditLogRecord]:
        """Every entry of a trace, in insertion order."""
        return await self._read(AuditLogRecord.trace_id == trace_id, limit=limit)

    async def latest(self, event_types: tuple[str, ...]) -> AuditLogRecord | None:
        """The most recent entry of one of ``event_types``."""
        return (
            await self.session.execute(
                select(AuditLogRecord)
                .where(AuditLogRecord.event_type.in_(event_types))
                .order_by(AuditLogRecord.seq.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

    async def _read(self, condition: ColumnElement[bool], *, limit: int) -> list[AuditLogRecord]:
        if not 1 <= limit <= MAX_READ:
            raise ValueError(f"limit must be between 1 and {MAX_READ}")
        statement = (
            select(AuditLogRecord).where(condition).order_by(AuditLogRecord.seq).limit(limit)
        )
        return list((await self.session.execute(statement)).scalars())
