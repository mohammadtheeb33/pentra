"""Bounded point-in-time sampling from the existing authoritative feature history."""

from datetime import datetime

from sqlalchemy import func, or_, select
from sqlalchemy.orm import aliased

from packages.database.models import FeatureVectorRecord, SecurityEventRecord
from packages.database.repository import Repository
from packages.features import MAX_AGGREGATION_WINDOW, EventFeatureVector, FeatureVectorError


def _record(
    row: FeatureVectorRecord,
    received_at: datetime | None,
    host_id: str | None,
    timestamp: datetime | None,
) -> EventFeatureVector:
    if received_at is None or timestamp is None:
        raise FeatureVectorError("baseline feature has no source provenance")
    if host_id != row.host_id or min(timestamp, received_at) != row.window_end:
        raise FeatureVectorError("baseline feature disagrees with source provenance")
    return EventFeatureVector.model_validate(
        {
            "id": row.id,
            "event_id": row.event_id,
            "host_id": row.host_id,
            "window_start": row.window_start,
            "window_end": row.window_end,
            "known_at": received_at,
            "feature_schema_version": row.feature_schema_version,
            "features": row.features,
        }
    )


class StatisticalHistoryRepository(Repository[FeatureVectorRecord]):
    """Read-only baseline queries; no new authoritative state or alternate feature schema."""

    model = FeatureVectorRecord

    async def current(self, vector: EventFeatureVector) -> EventFeatureVector | None:
        """Confirm the published vector is committed and agrees with persisted provenance."""
        result = (
            await self.session.execute(
                select(
                    self.model,
                    SecurityEventRecord.received_at,
                    SecurityEventRecord.host_id,
                    SecurityEventRecord.timestamp,
                )
                .outerjoin(SecurityEventRecord, self.model.event_id == SecurityEventRecord.event_id)
                .where(self.model.id == vector.id)
            )
        ).one_or_none()
        return None if result is None else _record(*result)

    async def history(
        self, vector: EventFeatureVector, *, since: datetime, max_samples: int
    ) -> list[EventFeatureVector]:
        """Latest eligible vector per UTC bucket, before current knowledge and feature windows.

        Query at most twice the final sample bound: the pure selector then enforces
        spacing between actual timestamps in adjacent buckets. Missing provenance is
        retained for validation rather than silently treated as known historical data.
        """
        if not 2 <= max_samples <= 2048:
            raise ValueError("max_samples must be between 2 and 2048")
        if since.tzinfo is None or since >= vector.window_end - MAX_AGGREGATION_WINDOW:
            raise ValueError("history query needs an aware earlier lower bound")
        bucket = func.floor(
            func.extract("epoch", self.model.window_end)
            / int(MAX_AGGREGATION_WINDOW.total_seconds())
        )
        ranked = (
            select(
                self.model,
                SecurityEventRecord.received_at.label("source_received_at"),
                SecurityEventRecord.host_id.label("source_host_id"),
                SecurityEventRecord.timestamp.label("source_timestamp"),
                func.row_number()
                .over(
                    partition_by=bucket,
                    order_by=(
                        self.model.window_end.desc(),
                        SecurityEventRecord.received_at.desc(),
                        self.model.id.desc(),
                    ),
                )
                .label("position"),
            )
            .outerjoin(SecurityEventRecord, self.model.event_id == SecurityEventRecord.event_id)
            .where(
                self.model.host_id == vector.host_id,
                self.model.feature_schema_version == vector.feature_schema_version,
                self.model.window_end >= since,
                self.model.window_end <= vector.window_end - MAX_AGGREGATION_WINDOW,
                or_(
                    SecurityEventRecord.received_at < vector.known_at,
                    SecurityEventRecord.received_at.is_(None),
                ),
            )
            .subquery()
        )
        feature = aliased(self.model, ranked)
        query = (
            select(
                feature,
                ranked.c.source_received_at,
                ranked.c.source_host_id,
                ranked.c.source_timestamp,
            )
            .where(ranked.c.position == 1)
            .order_by(feature.window_end.desc(), feature.id.desc())
            .limit(2 * max_samples)
        )
        return [_record(*row) for row in await self.session.execute(query)]
