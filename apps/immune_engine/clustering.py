"""The threat clustering service: load derived anomalies, run DBSCAN, persist the snapshot.

One run covers a window of detection time. Loading happens in a read-only, repeatable-
read snapshot; clustering runs off the event loop; the run, its clusters and member-
ships, and the threat references are written in one transaction. Re-running an
identical run stores nothing new (content-addressed ids).

Clustering only describes. The service publishes nothing to Kafka, never calls a
response policy and changes nothing on threats except ``cluster_id``: grouping
anomalies into a possible campaign must never trigger a response by itself.
"""

import asyncio
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Self
from uuid import UUID

from pydantic import JsonValue
from sqlalchemy import text

from apps.immune_engine.settings import ClusteringServiceSettings
from packages.clustering import ClusteringParameters, ClusteringRun
from packages.clustering.engine import cluster_anomalies
from packages.database import Database
from packages.database.repositories import ClusterRepository

logger = logging.getLogger(__name__)


class ClusterInputTooLargeError(Exception):
    """The window holds more anomalies than ``CLUSTER_MAX_ITEMS``; nothing was clustered."""


@dataclass(frozen=True, slots=True)
class ClusterSummary:
    """One cluster, as reported to an operator (no member identities)."""

    id: UUID
    label: int
    size: int
    host_count: int
    stability: float | None
    codes: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ClusterRunReport:
    """What a run produced."""

    run_id: UUID
    stored: bool
    window_start: datetime
    window_end: datetime
    input_count: int
    noise_count: int
    assigned_threats: int
    quality: dict[str, JsonValue]
    clusters: tuple[ClusterSummary, ...] = field(default=())

    def to_json(self) -> dict[str, JsonValue]:
        """A JSON-serializable summary."""
        return {
            "run_id": str(self.run_id),
            "stored": self.stored,
            "window_start": self.window_start.isoformat(),
            "window_end": self.window_end.isoformat(),
            "input_count": self.input_count,
            "noise_count": self.noise_count,
            "cluster_count": len(self.clusters),
            "assigned_threats": self.assigned_threats,
            "quality": self.quality,
            "clusters": [
                {
                    "id": str(cluster.id),
                    "label": cluster.label,
                    "size": cluster.size,
                    "host_count": cluster.host_count,
                    "stability": cluster.stability,
                    "codes": list(cluster.codes),
                }
                for cluster in self.clusters
            ],
        }


class ClusterService:
    """Runs threat clustering over one window at a time."""

    def __init__(
        self,
        database: Database,
        parameters: ClusteringParameters,
        *,
        max_items: int,
        assign_threats: bool = True,
    ) -> None:
        if max_items < parameters.min_samples:
            raise ValueError("max_items must allow at least one cluster")
        self._database = database
        self._parameters = ClusteringParameters.model_validate(parameters.model_dump())
        self._max_items = max_items
        self._assign_threats = assign_threats

    @classmethod
    def from_settings(cls, settings: ClusteringServiceSettings, database: Database) -> Self:
        """Build the service from validated ``CLUSTER_*`` settings."""
        return cls(
            database,
            ClusteringParameters.from_settings(settings),
            max_items=settings.cluster_max_items,
            assign_threats=settings.cluster_assign_threats,
        )

    async def run(self, *, window_start: datetime, window_end: datetime) -> ClusterRunReport:
        """Cluster the anomalies detected in ``[window_start, window_end)``.

        Raises:
            ClusterInputTooLargeError: More than ``max_items`` anomalies qualify.
            ValueError: An invalid window.
        """
        started = time.perf_counter()
        async with self._database.transaction() as session:
            await session.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"))
            points = await ClusterRepository(session).load_points(
                window_start=window_start,
                window_end=window_end,
                min_anomaly_score=self._parameters.min_anomaly_score,
                limit=self._max_items + 1,
            )
        if len(points) > self._max_items:
            logger.error(
                "too many anomalies to cluster in one run",
                extra={"action": "cluster_run_refused", "limit": self._max_items},
            )
            raise ClusterInputTooLargeError(
                f"more than {self._max_items} anomalies qualify; shorten the window or raise "
                "CLUSTER_MAX_ITEMS"
            )
        run = await asyncio.to_thread(
            cluster_anomalies,
            points,
            self._parameters,
            window_start=window_start,
            window_end=window_end,
        )
        async with self._database.transaction() as session:
            repository = ClusterRepository(session)
            stored = await repository.store_run(run)
            assigned = await repository.assign_threats(run.id) if self._assign_threats else 0
        report = _report(run, stored=stored, assigned=assigned)
        logger.info(
            "threat clustering run completed",
            extra={
                "action": "cluster_run_completed",
                "cluster_run_id": str(run.id),
                "stored": stored,
                "input_count": run.input_count,
                "cluster_count": len(run.clusters),
                "noise_count": len(run.noise_ids),
                "assigned_threats": assigned,
                "silhouette": run.quality.get("silhouette"),
                "mean_stability": run.quality.get("mean_stability"),
                "latency_ms": round((time.perf_counter() - started) * 1000, 3),
            },
        )
        return report


def _report(run: ClusteringRun, *, stored: bool, assigned: int) -> ClusterRunReport:
    return ClusterRunReport(
        run_id=run.id,
        stored=stored,
        window_start=run.window_start,
        window_end=run.window_end,
        input_count=run.input_count,
        noise_count=len(run.noise_ids),
        assigned_threats=assigned,
        quality=run.quality,
        clusters=tuple(
            ClusterSummary(
                id=cluster.id,
                label=cluster.label,
                size=cluster.size,
                host_count=cluster.host_count,
                stability=cluster.stability,
                codes=tuple(cluster.explanation.codes),
            )
            for cluster in run.clusters
        ),
    )
