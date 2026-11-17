"""Bounded point-in-time sampling from the existing authoritative feature history."""

from collections.abc import Sequence
from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.orm import aliased

from packages.database.models import FeatureVectorRecord, SecurityEventRecord
from packages.database.repositories.network_scope import same_network_as_vector
from packages.database.repository import Repository
from packages.features import MAX_AGGREGATION_WINDOW, EventFeatureVector, FeatureVectorError
from packages.features.entity import same_source


def _text(address: object) -> str | None:
    return None if address is None else str(address)


def record_of(
    row: FeatureVectorRecord,
    received_at: datetime | None,
    host_id: str | None,
    timestamp: datetime | None,
    src_ip: object = None,
    dst_ip: object = None,
) -> EventFeatureVector:
    """The stored vector with its event's provenance, or :class:`FeatureVectorError`.

    The vector's host is the event's, or (entity scope) an entity at one of its endpoints.
    """
    if received_at is None or timestamp is None:
        raise FeatureVectorError("baseline feature has no source provenance")
    if not same_source(row.host_id, host_id, _text(src_ip), _text(dst_ip)) or (
        min(timestamp, received_at) != row.window_end
    ):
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
        result = await self.current_row(vector)
        return None if result is None else record_of(*result)

    async def current_rows(self, vectors: Sequence[EventFeatureVector]) -> dict[UUID, Any]:
        """:meth:`current_row` of many vectors in one statement, by vector id."""
        if not vectors:
            return {}
        rows = await self.session.execute(
            select(
                self.model,
                SecurityEventRecord.received_at,
                SecurityEventRecord.host_id,
                SecurityEventRecord.timestamp,
                SecurityEventRecord.src_ip,
                SecurityEventRecord.dst_ip,
            )
            .outerjoin(SecurityEventRecord, self.model.event_id == SecurityEventRecord.event_id)
            .where(self.model.id.in_([vector.id for vector in vectors]))
        )
        return {row[0].id: tuple(row) for row in rows}

    async def current_row(self, vector: EventFeatureVector) -> Any:  # noqa: ANN401 - SQL row
        """The stored vector and its event's receipt, host and time (None columns: no event)."""
        return (
            await self.session.execute(
                select(
                    self.model,
                    SecurityEventRecord.received_at,
                    SecurityEventRecord.host_id,
                    SecurityEventRecord.timestamp,
                    SecurityEventRecord.src_ip,
                    SecurityEventRecord.dst_ip,
                )
                .outerjoin(SecurityEventRecord, self.model.event_id == SecurityEventRecord.event_id)
                .where(self.model.id == vector.id)
            )
        ).one_or_none()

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
                SecurityEventRecord.src_ip.label("source_src_ip"),
                SecurityEventRecord.dst_ip.label("source_dst_ip"),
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
                same_network_as_vector(vector.id, self.model.network_id),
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
                ranked.c.source_src_ip,
                ranked.c.source_dst_ip,
            )
            .where(ranked.c.position == 1)
            .order_by(feature.window_end.desc(), feature.id.desc())
            .limit(2 * max_samples)
        )
        return [record_of(*row) for row in await self.session.execute(query)]
