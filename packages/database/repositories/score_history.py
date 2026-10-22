"""Causal, bounded reads of a host's earlier final scores for dynamic detection levels."""

from datetime import datetime, timedelta
from uuid import UUID

from sqlalchemy import Select, select, union_all

from packages.database.models import AnomalyResultRecord, FeatureVectorRecord, SecurityEventRecord
from packages.database.repository import Repository
from packages.features import EventFeatureVector
from packages.fusion.levels import LevelPolicy, ScoreSample


def _hour_start(moment: datetime) -> datetime:
    return moment.replace(minute=0, second=0, microsecond=0)


class ScoreHistoryRepository(Repository[AnomalyResultRecord]):
    """Read-only; the stored final results stay the only source of truth (no cache)."""

    model = AnomalyResultRecord

    def _range(
        self,
        vector: EventFeatureVector,
        fusion_version: str,
        start: datetime,
        end: datetime,
        limit: int,
    ) -> Select[UUID, datetime, float]:
        """The latest ``limit`` results of the host observed in ``[start, end)``.

        Causal: only results whose source event was received before the current one, and
        observed before it. Each range is an index range scan on
        ``feature_vectors (host_id, window_end)``.
        """
        return (
            select(
                self.model.id.label("anomaly_id"),
                FeatureVectorRecord.window_end.label("observed_at"),
                self.model.final_score.label("score"),
            )
            .join(FeatureVectorRecord, FeatureVectorRecord.id == self.model.feature_vector_id)
            .join(SecurityEventRecord, SecurityEventRecord.event_id == FeatureVectorRecord.event_id)
            .where(
                FeatureVectorRecord.host_id == vector.host_id,
                FeatureVectorRecord.window_end >= start,
                FeatureVectorRecord.window_end < min(end, vector.window_end),
                self.model.host_id == vector.host_id,
                self.model.fusion_version == fusion_version,
                SecurityEventRecord.received_at < vector.known_at,
            )
            .order_by(FeatureVectorRecord.window_end.desc(), self.model.id.desc())
            .limit(limit)
        )

    async def history(
        self, vector: EventFeatureVector, *, fusion_version: str, policy: LevelPolicy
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
        ranges = [
            self._range(
                vector,
                fusion_version,
                observed - timedelta(hours=policy.host_hours),
                observed,
                policy.max_samples // 2,
            )
        ]
        for day in range(days):
            start = _hour_start(observed) - timedelta(days=day)
            ranges.append(
                self._range(vector, fusion_version, start, start + timedelta(hours=1), per_day)
            )
        query = union_all(*(item.subquery().select() for item in ranges))
        unique: dict[UUID, ScoreSample] = {}
        for row in (await self.session.execute(query)).all():
            sample = ScoreSample(anomaly_id=row[0], observed_at=row[1], score=row[2])
            unique.setdefault(sample.anomaly_id, sample)
        return sorted(unique.values(), key=lambda item: (item.observed_at, str(item.anomaly_id)))
