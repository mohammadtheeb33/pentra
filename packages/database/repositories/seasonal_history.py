"""An entity's earlier complete windows around the same time of week (Step 2.21-b).

The reference of :mod:`packages.statistical.seasonal`: for each slot ``(start, end]`` the
newest ``limit`` window vectors of the same network and entity, feature set 5.0, tick
trigger, complete (``state_complete``: a window whose counts are lower bounds is no
reference). Read from ``feature_vectors``, the source of truth; nothing is cached. Each
slot is an index range scan on ``feature_vectors (host_id, window_end)``.
"""

import functools
from collections.abc import Sequence
from datetime import datetime
from typing import Any

from sqlalchemy import CompoundSelect, bindparam, select, union_all

from packages.database.models import FeatureVectorRecord
from packages.database.repository import Repository
from packages.features.window_record import EntityWindowVector
from packages.statistical.seasonal import SeasonalSample


@functools.cache
def _statement(slots: int) -> CompoundSelect[Any]:
    vector = FeatureVectorRecord
    parts = [
        select(vector.window_end, vector.features)
        .where(
            vector.host_id == bindparam("host_id"),
            vector.network_id.is_not_distinct_from(bindparam("network_id")),
            vector.feature_schema_version == "5.0",
            vector.window_trigger == "tick",
            vector.state_complete.is_(True),
            vector.window_end > bindparam(f"start_{index}"),
            vector.window_end <= bindparam(f"end_{index}"),
            vector.window_end < bindparam("before"),
        )
        .order_by(vector.window_end.desc())
        .limit(bindparam(f"limit_{index}"))
        .subquery()
        .select()
        for index in range(slots)
    ]
    return union_all(*parts)


class SeasonalHistoryRepository(Repository[FeatureVectorRecord]):
    """Read-only; the entity's reference windows."""

    model = FeatureVectorRecord

    async def samples(
        self,
        vector: EntityWindowVector,
        slots: Sequence[tuple[datetime, datetime]],
        *,
        per_slot: int,
    ) -> list[SeasonalSample]:
        """The newest ``per_slot`` complete windows of each slot, strictly before ``vector``."""
        if not slots or not 1 <= per_slot <= 2_048:
            raise ValueError("seasonal history needs slots and 1 <= per_slot <= 2048")
        parameters: dict[str, object] = {
            "host_id": vector.host_id,
            "network_id": vector.network_id,
            "before": vector.window_end,
        }
        for index, (start, end) in enumerate(slots):
            parameters[f"start_{index}"] = start
            parameters[f"end_{index}"] = end
            parameters[f"limit_{index}"] = per_slot
        rows = await self.session.execute(_statement(len(slots)), parameters)
        return [SeasonalSample(as_of, dict(features)) for as_of, features in rows]
