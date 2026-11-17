"""First-write authoritative anomaly persistence; repositories never commit."""

from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert

from packages.database.models import AnomalyResultRecord
from packages.database.repository import Repository
from packages.fusion.contracts import FusionResult
from packages.fusion.errors import FusionPersistenceError


class AnomalyResultRepository(Repository[AnomalyResultRecord]):
    """One row per feature/policy; repeated writes return the original result."""

    model = AnomalyResultRecord

    async def find(self, result_id: UUID) -> AnomalyResultRecord | None:
        """Read the immutable winner and its publication status."""
        return await self.session.get(self.model, result_id)

    async def store(
        self, result: FusionResult, *, producer: str, trace_id: str
    ) -> AnomalyResultRecord:
        """Insert all evidence atomically, preserving the first concurrent committed writer."""
        data = result.evidence()
        inserted: AnomalyResultRecord | None = await self.session.scalar(
            insert(self.model)
            .values(
                id=result.id,
                feature_vector_id=result.feature_vector_id,
                event_id=result.event_id,
                host_id=result.host_id,
                feature_schema_version=result.feature_schema_version,
                fusion_version=result.fusion_version,
                if_score=result.if_score,
                ae_score=result.ae_score,
                stat_score=result.stat_score,
                final_score=result.final_anomaly_score,
                confidence=None,
                degraded=result.degraded,
                missing_detectors=data["missing_detectors"],
                reason_codes=data["reason_codes"],
                effective_weights=data["effective_weights"],
                model_versions=data["model_versions"],
                payload=data,
                producer=producer,
                trace_id=trace_id,
                created_at=result.created_at,
                published_at=None,
                detection_level=result.detection_level,
            )
            # Both the deterministic PK and the feature/policy key can arbitrate a
            # concurrent duplicate. Targeting only one can race the other unique index.
            .on_conflict_do_nothing()
            .returning(self.model)
        )
        if inserted is not None:
            return inserted
        row = await self.find(result.id)  # a concurrent writer won: return its row
        if row is None:
            raise FusionPersistenceError("anomaly identity conflicts with its unique domain key")
        return row

    async def find_many(self, result_ids: Sequence[UUID]) -> list[AnomalyResultRecord]:
        """The stored results among ``result_ids`` (one statement)."""
        if not result_ids:
            return []
        rows = await self.session.scalars(
            select(self.model).where(self.model.id.in_(list(result_ids)))
        )
        return list(rows)

    async def mark_published_many(self, result_ids: Sequence[UUID]) -> None:
        """Set delivery once for each; a missing result is an error, as for one."""
        written = set(
            await self.session.scalars(
                update(self.model)
                .where(self.model.id.in_(list(result_ids)), self.model.published_at.is_(None))
                .values(published_at=func.greatest(self.model.created_at, datetime.now(UTC)))
                .returning(self.model.id)
            )
        )
        missing = [identity for identity in result_ids if identity not in written]
        if missing and len(await self.find_many(missing)) != len(set(missing)):
            raise FusionPersistenceError("cannot acknowledge a missing anomaly result")

    async def mark_published(self, result_id: UUID) -> None:
        """Set delivery once; duplicate acknowledgements cannot rewrite its timestamp."""
        written = await self.session.scalar(
            update(self.model)
            .where(
                self.model.id == result_id,
                self.model.published_at.is_(None),
            )
            .values(published_at=func.greatest(self.model.created_at, datetime.now(UTC)))
            .returning(self.model.id)
        )
        if written is None and await self.find(result_id) is None:
            raise FusionPersistenceError("cannot acknowledge a missing anomaly result")

    async def pending(self, limit: int = 100) -> list[AnomalyResultRecord]:
        """Bounded delivery recovery independent of Kafka retention or the current policy."""
        if not 1 <= limit <= 1000:
            raise ValueError("pending limit must be between 1 and 1000")
        return list(
            (
                await self.session.scalars(
                    select(self.model)
                    .where(self.model.published_at.is_(None))
                    .order_by(self.model.created_at, self.model.id)
                    .limit(limit)
                )
            ).all()
        )
