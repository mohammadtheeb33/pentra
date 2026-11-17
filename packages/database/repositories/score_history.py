"""Causal, bounded reads of a host's earlier final scores for dynamic detection levels.

Read on every fused vector, so the statement is built once per shape (number of day
ranges and their limits) with bound parameters and reused: SQLAlchemy then compiles it
once and PostgreSQL receives the same text, instead of nine freshly built range queries
per vector (Step 2.14: building them cost more than running them). Rows whose values are
valid by construction skip per-row model validation; any other row is validated in full,
so a corrupt stored score still fails exactly as before.
"""

import functools
import math
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from sqlalchemy import CompoundSelect, bindparam, select, union_all
from sqlalchemy.orm import aliased

from packages.database.models import AnomalyResultRecord, FeatureVectorRecord, SecurityEventRecord
from packages.database.repository import Repository
from packages.features.window_record import AnyFeatureVector
from packages.fusion.levels import LevelPolicy, ScoreSample


def _hour_start(moment: datetime) -> datetime:
    return moment.replace(minute=0, second=0, microsecond=0)


@functools.cache
def _statement(ranges: int) -> CompoundSelect[Any]:
    """The union of ``ranges`` causal host ranges, every value a bound parameter.

    Each range: the latest ``limit_i`` results of the host observed in ``[start_i,
    end_i)``, whose source event was received before the current one, in the current
    vector's network (or the lab) and fusion version. Each range is an index range scan on
    ``feature_vectors (host_id, window_end)``.
    """
    current = aliased(FeatureVectorRecord, name="scope_vector")
    network = (
        select(current.network_id).where(current.id == bindparam("vector_id")).scalar_subquery()
    )
    result = AnomalyResultRecord
    parts = []
    for index in range(ranges):
        parts.append(
            select(
                result.id.label("anomaly_id"),
                FeatureVectorRecord.window_end.label("observed_at"),
                result.final_score.label("score"),
            )
            .join(FeatureVectorRecord, FeatureVectorRecord.id == result.feature_vector_id)
            .join(SecurityEventRecord, SecurityEventRecord.event_id == FeatureVectorRecord.event_id)
            .where(
                FeatureVectorRecord.host_id == bindparam("host_id"),
                FeatureVectorRecord.network_id.is_not_distinct_from(network),
                FeatureVectorRecord.window_end >= bindparam(f"start_{index}"),
                FeatureVectorRecord.window_end < bindparam(f"end_{index}"),
                result.host_id == bindparam("host_id"),
                result.fusion_version == bindparam("fusion_version"),
                SecurityEventRecord.received_at < bindparam("known_at"),
            )
            .order_by(FeatureVectorRecord.window_end.desc(), result.id.desc())
            .limit(bindparam(f"limit_{index}"))
            .subquery()
            .select()
        )
    return union_all(*parts)


def _sample(anomaly_id: Any, observed_at: Any, score: Any) -> ScoreSample:  # noqa: ANN401
    """A sample; fully validated unless its values are valid by construction."""
    if (
        isinstance(anomaly_id, UUID)
        and isinstance(observed_at, datetime)
        and observed_at.utcoffset() == timedelta(0)
        and type(score) is float
        and math.isfinite(score)
        and 0.0 <= score <= 1.0
    ):
        return ScoreSample.model_construct(
            anomaly_id=anomaly_id, observed_at=observed_at.astimezone(UTC), score=score
        )
    return ScoreSample(anomaly_id=anomaly_id, observed_at=observed_at, score=score)


class ScoreHistoryRepository(Repository[AnomalyResultRecord]):
    """Read-only; the stored final results stay the only source of truth (no cache)."""

    model = AnomalyResultRecord

    async def history(
        self, vector: AnyFeatureVector, *, fusion_version: str, policy: LevelPolicy
    ) -> list[ScoreSample]:
        """The samples both contexts may use, in one round trip, at most ``max_samples``.

        Half the bound goes to the host context (the latest results within
        ``host_hours``); the other half is spread over the same UTC hour today and on each
        of the ``host_hour_days`` earlier days (the hour context of
        :func:`packages.fusion.levels.adapt`), so a busy host's recent minutes cannot crowd
        the earlier days out. A result in both ranges appears once.
        """
        observed = vector.window_end
        days = policy.host_hour_days + 1
        per_day = max(1, policy.max_samples // (2 * days))
        bounds = [
            (observed - timedelta(hours=policy.host_hours), observed, policy.max_samples // 2)
        ]
        for day in range(days):
            start = _hour_start(observed) - timedelta(days=day)
            bounds.append((start, start + timedelta(hours=1), per_day))
        parameters: dict[str, object] = {
            "vector_id": vector.id,
            "host_id": vector.host_id,
            "fusion_version": fusion_version,
            "known_at": vector.known_at,
        }
        for index, (start, end, limit) in enumerate(bounds):
            parameters[f"start_{index}"] = start
            parameters[f"end_{index}"] = min(end, observed)
            parameters[f"limit_{index}"] = limit
        unique: dict[UUID, ScoreSample] = {}
        rows = (await self.session.execute(_statement(len(bounds)), parameters)).all()
        for anomaly_id, observed_at, score in rows:
            if anomaly_id not in unique:
                unique[anomaly_id] = _sample(anomaly_id, observed_at, score)
        return sorted(unique.values(), key=lambda item: (item.observed_at, str(item.anomaly_id)))
