"""Real anomaly results and clusters for clustering tests (event → vector → fused result)."""

import random
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from packages.database import Database
from packages.database.models import ClusterRecord, ClusterRunRecord
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.events.canonical import parse_canonical_event
from packages.features import EventFeatureVector, FeatureVector
from packages.fusion.contracts import contribution
from packages.fusion.engine import fuse
from tests.unit.clustering.samples import brute_force, one_off, port_scan
from tests.unit.events.canonical.samples import authentication
from tests.unit.fusion.helpers import policy, results, version


@dataclass(frozen=True, slots=True)
class StoredAnomaly:
    """A stored final anomaly and its lineage."""

    anomaly_id: UUID
    event_id: UUID
    vector: EventFeatureVector


def feature_vector(
    event_id: UUID, host: str, at: datetime, features: dict[str, float]
) -> EventFeatureVector:
    """A canonical vector with ``features`` (counts rounded to integers)."""
    values = {
        name: float(value) if name == "event_rate" else round(value)
        for name, value in features.items()
    }
    return EventFeatureVector.from_vector(
        event_id,
        FeatureVector.model_validate(
            {
                "host_id": host,
                "as_of": at,
                "known_at": at,
                "hour_of_day": at.hour,
                "day_of_week": at.weekday(),
                **values,
            }
        ),
    )


async def store_anomaly(
    database: Database,
    *,
    host: str,
    at: datetime,
    features: dict[str, float],
    scores: tuple[float, float, float] = (0.9, 0.9, 0.9),
) -> StoredAnomaly:
    """Store a security event, its feature vector and a fused final result."""
    event = parse_canonical_event(
        authentication(host_id=host, timestamp=at.isoformat(), received_at=at.isoformat())
    )
    vector = feature_vector(event.event_id, host, at, features)
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([event])
        await FeatureVectorRepository(session).store_vectors([vector])
    anomaly_id = await rescore(database, vector, scores)
    return StoredAnomaly(anomaly_id, event.event_id, vector)


async def rescore(
    database: Database,
    vector: EventFeatureVector,
    scores: tuple[float, float, float],
    *,
    revision: str = "v1",
) -> UUID:
    """Store a (further) final result for ``vector`` under fusion policy ``revision``."""
    signals = {
        name: contribution(name, result, vector, expected_version=version(result))
        for name, result in results(vector, scores).items()
    }
    fused = fuse(vector, signals, policy(fusion_policy_revision=revision))
    async with database.transaction() as session:
        stored = await AnomalyResultRepository(session).store(
            fused, producer="clustering-test", trace_id="c" * 32
        )
    return stored.id


async def campaigns(database: Database) -> dict[str, list[StoredAnomaly]]:
    """Two campaigns across three hosts each, and one isolated anomaly."""
    rng = random.Random(11)
    observed = datetime.now(UTC) - timedelta(hours=2)
    stored: dict[str, list[StoredAnomaly]] = {"brute_force": [], "port_scan": [], "lone": []}
    for index in range(6):
        for name, profile in (("brute_force", brute_force), ("port_scan", port_scan)):
            stored[name].append(
                await store_anomaly(
                    database,
                    host=f"{name}-{index % 3}",
                    at=observed + timedelta(minutes=index),
                    features=profile(rng),
                )
            )
    stored["lone"].append(
        await store_anomaly(database, host="lone", at=observed, features=one_off(rng))
    )
    return stored


async def insert_cluster(database: Database, *, window_end: datetime | None = None) -> UUID:
    """A minimal stored cluster (no members), for reference tests."""
    end = window_end or datetime.now(UTC)
    run_id, cluster_id = uuid4(), uuid4()
    async with database.transaction() as session:
        session.add(
            ClusterRunRecord(
                id=run_id,
                algorithm="dbscan",
                feature_set="cluster-features-v1",
                parameters={},
                window_start=end - timedelta(hours=1),
                window_end=end,
                input_sha256="0" * 64,
                input_count=3,
                clustered_count=3,
                noise_count=0,
                cluster_count=1,
                quality={},
            )
        )
        await session.flush()
        session.add(
            ClusterRecord(
                id=cluster_id,
                run_id=run_id,
                label=0,
                size=3,
                core_count=3,
                host_count=1,
                first_seen=end - timedelta(minutes=30),
                last_seen=end,
                mean_anomaly_score=0.9,
                max_anomaly_score=0.9,
                radius=0.1,
                stability=None,
                centroid={},
                explanation={},
            )
        )
    return cluster_id
