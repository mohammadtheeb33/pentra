"""Threat clustering persistence. Repositories never commit.

Inputs are read from ``anomaly_results`` and ``feature_vectors`` only: the numeric
windowed features, the final score, fusion reason codes and the statistical detector's
top feature names. Raw telemetry (``security_events``) and payload values are never read,
so they can never reach the clustering space.
"""

import json
from collections.abc import Iterable
from datetime import datetime
from typing import Any, Final
from uuid import UUID

from sqlalchemy import TextClause, select, text
from sqlalchemy.dialects.postgresql import insert

from packages.clustering import CLUSTER_FEATURES, AnomalyPoint, ClusteringRun
from packages.database.models import (
    ClusterMemberRecord,
    ClusterNoiseRecord,
    ClusterRecord,
    ClusterRunRecord,
)
from packages.database.repositories.security_events import DEFAULT_QUERY_LIMIT, MAX_QUERY_LIMIT
from packages.database.repository import Repository

_INSERT_CHUNK: Final = 2_000

LOAD_POINTS: Final[TextClause] = text("""
    SELECT latest.id, latest.host_id, latest.final_score, latest.reason_codes,
           latest.created_at, latest.statistical_top_features,
           fv.window_end, fv.features
    FROM (
        SELECT DISTINCT ON (ar.feature_vector_id)
               ar.id, ar.feature_vector_id, ar.host_id, ar.final_score, ar.reason_codes,
               ar.created_at,
               ar.payload #> '{detector_results,statistical,result,top_features}'
                   AS statistical_top_features
        FROM adis.anomaly_results AS ar
        WHERE ar.created_at >= :window_start AND ar.created_at < :window_end
        ORDER BY ar.feature_vector_id, ar.created_at DESC, ar.id DESC
    ) AS latest
    JOIN adis.feature_vectors AS fv ON fv.id = latest.feature_vector_id
    WHERE latest.final_score >= :min_anomaly_score
    ORDER BY latest.id
    LIMIT :limit
""")
"""The latest final result per feature vector detected in the window, if anomalous enough."""

ASSIGN_THREATS: Final[TextClause] = text("""
    WITH run AS (
        SELECT id, window_end, created_at FROM adis.cluster_runs WHERE id = :run_id
    ),
    votes AS (
        SELECT te.threat_id, cm.cluster_id, count(*) AS members
        FROM adis.cluster_members AS cm
        JOIN adis.anomaly_results AS ar ON ar.id = cm.anomaly_result_id
        JOIN adis.threat_events AS te ON te.event_id = ar.event_id
        WHERE cm.run_id = :run_id
        GROUP BY te.threat_id, cm.cluster_id
    ),
    choice AS (
        SELECT DISTINCT ON (threat_id) threat_id, cluster_id
        FROM votes
        ORDER BY threat_id, members DESC, cluster_id
    )
    UPDATE adis.threats AS t
    SET cluster_id = choice.cluster_id
    FROM choice, run
    WHERE t.id = choice.threat_id
      AND t.cluster_id IS DISTINCT FROM choice.cluster_id
      AND NOT EXISTS (
          SELECT 1
          FROM adis.clusters AS current
          JOIN adis.cluster_runs AS current_run ON current_run.id = current.run_id
          WHERE current.id = t.cluster_id
            AND (current_run.window_end, current_run.created_at)
                > (run.window_end, run.created_at)
      )
    RETURNING t.id
""")
"""Point each threat at the run's cluster holding most of its events, unless newer."""


def _json_list(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    items = json.loads(value) if isinstance(value, str) else value
    if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
        raise ValueError("expected a JSON array of strings")
    return tuple(items)


class ClusterRepository(Repository[ClusterRunRecord]):
    """Load clustering inputs, store runs and reference clusters from threats."""

    model = ClusterRunRecord

    async def load_points(
        self,
        *,
        window_start: datetime,
        window_end: datetime,
        min_anomaly_score: float,
        limit: int,
    ) -> list[AnomalyPoint]:
        """Anomalies detected in ``[window_start, window_end)``, ordered by result id.

        Only the latest final result of each feature vector counts, and only when its
        score is at least ``min_anomaly_score``. At most ``limit`` points are returned;
        callers ask for one more than they accept to detect an oversized window.
        """
        if window_start.tzinfo is None or window_end.tzinfo is None:
            raise ValueError("window bounds must be timezone-aware")
        if not window_start < window_end:
            raise ValueError("window_start must be before window_end")
        rows = await self.session.execute(
            LOAD_POINTS,
            {
                "window_start": window_start,
                "window_end": window_end,
                "min_anomaly_score": min_anomaly_score,
                "limit": limit,
            },
        )
        points: list[AnomalyPoint] = []
        for row in rows.mappings():
            features: dict[str, Any] = (
                json.loads(row["features"]) if isinstance(row["features"], str) else row["features"]
            )
            points.append(
                AnomalyPoint(
                    anomaly_result_id=row["id"],
                    host_id=row["host_id"],
                    observed_at=row["window_end"],
                    detected_at=row["created_at"],
                    final_score=row["final_score"],
                    features={name: features[name] for name in CLUSTER_FEATURES},
                    reason_codes=_json_list(row["reason_codes"]),
                    statistical_top_features=_json_list(row["statistical_top_features"]),
                )
            )
        return points

    async def store_run(self, run: ClusteringRun) -> bool:
        """Insert the run, its clusters, memberships and noise; ``False`` if stored before.

        Run ids are content-addressed, so an identical run is stored once. Every noise
        anomaly (DBSCAN label -1) gets a ``cluster_noise`` row, so "was this anomaly noise
        in that run?" can be answered per anomaly (audit ADIS-P3-008).
        """
        inserted = await self.session.scalar(
            insert(ClusterRunRecord)
            .values(
                id=run.id,
                algorithm=run.parameters.algorithm,
                feature_set=run.parameters.feature_set,
                parameters=run.parameters.model_dump(mode="json"),
                window_start=run.window_start,
                window_end=run.window_end,
                input_sha256=run.input_sha256,
                input_count=run.input_count,
                clustered_count=run.clustered_count,
                noise_count=len(run.noise_ids),
                cluster_count=len(run.clusters),
                quality=run.quality,
            )
            .on_conflict_do_nothing(index_elements=["id"])
            .returning(ClusterRunRecord.id)
        )
        if inserted is None:
            return False
        if run.clusters:
            await self.session.execute(
                insert(ClusterRecord),
                [
                    {
                        "id": cluster.id,
                        "run_id": run.id,
                        "label": cluster.label,
                        "size": cluster.size,
                        "core_count": len(cluster.core_ids),
                        "host_count": cluster.host_count,
                        "first_seen": cluster.first_seen,
                        "last_seen": cluster.last_seen,
                        "mean_anomaly_score": cluster.mean_anomaly_score,
                        "max_anomaly_score": cluster.max_anomaly_score,
                        "radius": cluster.radius,
                        "stability": cluster.stability,
                        "centroid": cluster.centroid,
                        "explanation": cluster.explanation.model_dump(mode="json"),
                    }
                    for cluster in run.clusters
                ],
            )
        members = [
            {
                "cluster_id": cluster.id,
                "anomaly_result_id": member,
                "run_id": run.id,
                "is_core": member in core,
                "distance": distance,
            }
            for cluster in run.clusters
            for core in [set(cluster.core_ids)]
            for member, distance in zip(cluster.member_ids, cluster.distances, strict=True)
        ]
        for start in range(0, len(members), _INSERT_CHUNK):
            await self.session.execute(
                insert(ClusterMemberRecord), members[start : start + _INSERT_CHUNK]
            )
        noise = [{"run_id": run.id, "anomaly_result_id": item} for item in run.noise_ids]
        for start in range(0, len(noise), _INSERT_CHUNK):
            await self.session.execute(
                insert(ClusterNoiseRecord), noise[start : start + _INSERT_CHUNK]
            )
        return True

    async def noise(self, run_id: UUID) -> list[UUID]:
        """The anomalies the run left unclustered, by id."""
        return list(
            await self.session.scalars(
                select(ClusterNoiseRecord.anomaly_result_id)
                .where(ClusterNoiseRecord.run_id == run_id)
                .order_by(ClusterNoiseRecord.anomaly_result_id)
            )
        )

    async def noise_runs(self, anomaly_result_id: UUID) -> list[UUID]:
        """The runs in which the anomaly was noise, newest window first."""
        return list(
            await self.session.scalars(
                select(ClusterNoiseRecord.run_id)
                .join(ClusterRunRecord, ClusterRunRecord.id == ClusterNoiseRecord.run_id)
                .where(ClusterNoiseRecord.anomaly_result_id == anomaly_result_id)
                .order_by(ClusterRunRecord.window_end.desc(), ClusterRunRecord.created_at.desc())
            )
        )

    async def assign_threats(self, run_id: UUID) -> int:
        """Reference the run's clusters from the threats containing their anomalies.

        A threat points at the run's cluster that holds most of its events (ties: the
        smallest cluster id). A threat already pointing at a cluster of a newer run
        (later window end, then later creation) keeps it. Only ``cluster_id`` changes;
        status, severity and ``known_threat`` are never touched. Returns the number of
        threats changed.
        """
        return len((await self.session.execute(ASSIGN_THREATS, {"run_id": run_id})).all())

    async def find_run(self, run_id: UUID) -> ClusterRunRecord | None:
        """The run with ``run_id``, if any."""
        return await self.session.get(ClusterRunRecord, run_id)

    async def latest_runs(self, *, limit: int = DEFAULT_QUERY_LIMIT) -> list[ClusterRunRecord]:
        """Runs, newest window first."""
        _check_limit(limit)
        return list(
            await self.session.scalars(
                select(ClusterRunRecord)
                .order_by(ClusterRunRecord.window_end.desc(), ClusterRunRecord.created_at.desc())
                .limit(limit)
            )
        )

    async def clusters(self, run_id: UUID) -> list[ClusterRecord]:
        """The clusters of a run, by label."""
        return list(
            await self.session.scalars(
                select(ClusterRecord)
                .where(ClusterRecord.run_id == run_id)
                .order_by(ClusterRecord.label)
            )
        )

    async def members(self, cluster_id: UUID) -> list[ClusterMemberRecord]:
        """A cluster's memberships, closest to the centroid first."""
        return list(
            await self.session.scalars(
                select(ClusterMemberRecord)
                .where(ClusterMemberRecord.cluster_id == cluster_id)
                .order_by(ClusterMemberRecord.distance, ClusterMemberRecord.anomaly_result_id)
            )
        )

    async def clusters_for_anomalies(
        self, anomaly_result_ids: Iterable[UUID]
    ) -> dict[UUID, list[ClusterRecord]]:
        """Every cluster containing each anomaly result, newest run first."""
        wanted = list(dict.fromkeys(anomaly_result_ids))
        if len(wanted) > MAX_QUERY_LIMIT:
            raise ValueError(f"look up at most {MAX_QUERY_LIMIT} anomaly results at a time")
        found: dict[UUID, list[ClusterRecord]] = {item: [] for item in wanted}
        rows = await self.session.execute(
            select(ClusterMemberRecord.anomaly_result_id, ClusterRecord)
            .join(ClusterRecord, ClusterRecord.id == ClusterMemberRecord.cluster_id)
            .join(ClusterRunRecord, ClusterRunRecord.id == ClusterRecord.run_id)
            .where(ClusterMemberRecord.anomaly_result_id.in_(wanted))
            .order_by(ClusterRunRecord.window_end.desc(), ClusterRunRecord.created_at.desc())
        )
        for anomaly_id, cluster in rows:
            found[anomaly_id].append(cluster)
        return found


def _check_limit(limit: int) -> None:
    if not 1 <= limit <= MAX_QUERY_LIMIT:
        raise ValueError(f"limit must be between 1 and {MAX_QUERY_LIMIT}")
