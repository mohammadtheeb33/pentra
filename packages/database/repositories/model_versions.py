"""Typed registry persistence; the caller owns commit/rollback and lifecycle validation."""

import hashlib
from uuid import UUID

from sqlalchemy import select, text

from packages.database.models.model_versions import ModelVersionEventRecord, ModelVersionRecord
from packages.database.repositories.network_scope import NetworkScope
from packages.database.repository import Repository
from packages.model_registry.domain import AuditContext, ModelKey, ModelVersion, RegistryEvent


def snapshot(row: ModelVersionRecord) -> ModelVersion:
    """Detach a row, including fresh copies of its JSON metadata, from the session."""
    return ModelVersion.model_validate(
        {
            name: getattr(row, "metadata_json" if name == "metadata" else name)
            for name in ModelVersion.model_fields
        }
    )


class ModelVersionRepository(Repository[ModelVersionRecord]):
    """One repository for all families, with transaction-scoped family serialization."""

    model = ModelVersionRecord

    async def lock_family(self, model_type: str, network_id: UUID | None = None) -> None:
        """Serialize mutations of one family in one network, including a first activation.

        A row lock alone cannot lock an absent active row. A namespaced advisory lock
        works in transaction poolers; the partial unique index is an independent guard.
        Hash collisions only serialize unrelated scopes; they cannot weaken uniqueness.
        The lab's key (no network) is the one families always had.
        """
        scope = model_type if network_id is None else f"{model_type}/{network_id}"
        digest = hashlib.sha256(f"adis/model-registry/{scope}".encode()).digest()
        lock_id = int.from_bytes(digest[:8], byteorder="big", signed=True)
        await self.session.execute(text("SELECT pg_advisory_xact_lock(:id)"), {"id": lock_id})

    async def find_version(self, key: ModelKey, *, lock: bool = False) -> ModelVersionRecord | None:
        """Find one exact identity; optionally lock it within the caller's transaction."""
        query = select(self.model).where(
            self.model.model_type == key.model_type,
            self.model.model_name == key.model_name,
            self.model.version == key.version,
        )
        if lock:
            query = query.with_for_update()
        return await self.session.scalar(query)

    async def active(
        self, model_type: str, network_id: UUID | None = None, role: str | None = None
    ) -> ModelVersionRecord | None:
        """The family's sole active row in one network (None: the lab) and role, or None.

        ``role`` None is the network's own model (not a role model, Step 2.21-a). The
        database enforces at most one per family, network and role.
        """
        return await self.session.scalar(
            select(self.model).where(
                self.model.model_type == model_type,
                self.model.is_active.is_(True),
                NetworkScope(network_id).condition(self.model.network_id),
                self.model.scope_role.is_(None) if role is None else self.model.scope_role == role,
            )
        )

    async def list_versions(
        self,
        *,
        model_type: str | None = None,
        model_name: str | None = None,
        after: UUID | None = None,
        limit: int = 100,
    ) -> list[ModelVersionRecord]:
        """Bounded keyset pages, in stable UUID order, across names or families."""
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        query = select(self.model).order_by(self.model.id).limit(limit)
        if model_type is not None:
            query = query.where(self.model.model_type == model_type)
        if model_name is not None:
            query = query.where(self.model.model_name == model_name)
        if after is not None:
            query = query.where(self.model.id > after)
        return list((await self.session.scalars(query)).all())

    def record_event(
        self,
        row: ModelVersionRecord,
        action: str,
        previous: str | None,
        audit: AuditContext,
    ) -> None:
        """Stage a lifecycle journal event in the same transaction as the state change."""
        self.session.add(
            ModelVersionEventRecord(
                version_id=row.id,
                action=action,
                from_status=previous,
                to_status=row.status,
                actor=audit.actor,
                reason=audit.reason,
            )
        )

    async def history(
        self, version_id: UUID, *, after: UUID | None = None, limit: int = 100
    ) -> list[RegistryEvent]:
        """Return a bounded page of immutable audit events."""
        if not 1 <= limit <= 1000:
            raise ValueError("limit must be between 1 and 1000")
        query = (
            select(ModelVersionEventRecord)
            .where(ModelVersionEventRecord.version_id == version_id)
            .order_by(ModelVersionEventRecord.id)
            .limit(limit)
        )
        if after is not None:
            query = query.where(ModelVersionEventRecord.id > after)
        return [
            RegistryEvent.model_validate(row) for row in (await self.session.scalars(query)).all()
        ]
