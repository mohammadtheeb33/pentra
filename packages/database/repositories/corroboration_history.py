"""An entity's earlier ``weighted-mean-v7`` windows, for corroboration and risk (Step 2.21).

The same causal rules as the score history (:mod:`.score_history`): results of the same
host (or entity), network and fusion version, observed in the day before the current
vector, whose source event was received before the current one. Read from the stored
results only: PostgreSQL stays the source of truth, nothing is cached.
"""

import functools
from typing import Any

from sqlalchemy import Select, bindparam, select
from sqlalchemy.orm import aliased

from packages.database.models import AnomalyResultRecord, FeatureVectorRecord, SecurityEventRecord
from packages.database.repository import Repository
from packages.features.window_record import AnyFeatureVector
from packages.fusion.corroboration import RISK_HORIZON, Window, WindowEvidence


@functools.cache
def _statement() -> Select[Any]:
    current = aliased(FeatureVectorRecord, name="scope_vector")
    network = (
        select(current.network_id).where(current.id == bindparam("vector_id")).scalar_subquery()
    )
    result = AnomalyResultRecord
    return (
        select(
            FeatureVectorRecord.window_end,
            result.payload["corroboration"]["current"].label("current"),
            result.payload["corroboration"]["level"].astext.label("level"),
        )
        .join(FeatureVectorRecord, FeatureVectorRecord.id == result.feature_vector_id)
        .join(SecurityEventRecord, SecurityEventRecord.event_id == FeatureVectorRecord.event_id)
        .where(
            FeatureVectorRecord.host_id == bindparam("host_id"),
            FeatureVectorRecord.network_id.is_not_distinct_from(network),
            FeatureVectorRecord.window_end >= bindparam("start"),
            FeatureVectorRecord.window_end < bindparam("end"),
            result.host_id == bindparam("host_id"),
            result.fusion_version == bindparam("fusion_version"),
            SecurityEventRecord.received_at < bindparam("known_at"),
        )
        .order_by(FeatureVectorRecord.window_end.desc(), result.id.desc())
        .limit(bindparam("limit"))
    )


class CorroborationHistoryRepository(Repository[AnomalyResultRecord]):
    """Read-only; earlier windows of one entity, oldest first."""

    model = AnomalyResultRecord

    async def windows(
        self, vector: AnyFeatureVector, *, fusion_version: str, limit: int
    ) -> list[Window]:
        """At most ``limit`` of the newest earlier windows within :data:`RISK_HORIZON`.

        A stored result without corroboration evidence (another algorithm) is skipped;
        malformed evidence fails validation.
        """
        if not 1 <= limit <= 2_048:
            raise ValueError("limit must be between 1 and 2048")
        rows = await self.session.execute(
            _statement(),
            {
                "vector_id": vector.id,
                "host_id": vector.host_id,
                "start": vector.window_end - RISK_HORIZON,
                "end": vector.window_end,
                "fusion_version": fusion_version,
                "known_at": vector.known_at,
                "limit": limit,
            },
        )
        found = [
            WindowEvidence.model_validate(current).window(
                at, alerted=level in ("medium", "high", "critical")
            )
            for at, current, level in rows
            if current is not None
        ]
        found.reverse()
        return found
