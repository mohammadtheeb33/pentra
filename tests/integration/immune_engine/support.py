"""Stored final anomalies, processors and shadow DQNs for immune runtime tests."""

import random
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sqlalchemy import func, select

from apps.immune_engine.memory import MemoryLookup
from apps.immune_engine.processor import ImmuneProcessor, LoadedDQN
from packages.config import Environment, ImmuneSettings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    PolicyDecisionRecord,
    ThreatAnomalyRecord,
    ThreatRecord,
)
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.dqn.contract import ACTIONS, OBSERVATION_VERSION, PREPROCESSING_VERSION
from packages.dqn.policy import DQNPolicy
from packages.events.canonical import parse_canonical_event
from packages.fusion.contracts import FusionResult, contribution
from packages.fusion.engine import fuse
from packages.immune.intake import FinalAnomaly
from packages.model_registry.domain import AuditContext, ModelKey, TrainingRun
from packages.model_registry.service import ModelRegistry
from packages.response import Decision, ResponsePolicy
from tests.integration.database.cluster_support import StoredAnomaly, feature_vector
from tests.unit.clustering.samples import brute_force
from tests.unit.dqn.support import TINY, constant_network, policy
from tests.unit.events.canonical.samples import authentication
from tests.unit.fusion.helpers import policy as fusion_policy
from tests.unit.fusion.helpers import results, version
from tests.unit.model_registry.helpers import MemoryStorage


def settings(**changes: Any) -> ImmuneSettings:  # noqa: ANN401
    """Central defaults with explicit test overrides, never developer environment values."""
    return ImmuneSettings.model_validate({"app_env": Environment.TEST, **changes})


def processor(
    database: Database,
    *,
    dqn: LoadedDQN | None = None,
    rule_policy: ResponsePolicy | None = None,
    memory: MemoryLookup | None = None,
    **changes: Any,  # noqa: ANN401
) -> ImmuneProcessor:
    """A processor over the real database (immune memory only when ``memory`` is given)."""
    return ImmuneProcessor(
        database,
        settings=settings(**changes),
        policy=rule_policy or ResponsePolicy(),
        dqn=dqn,
        memory=memory,
    )


async def stored(
    database: Database,
    *,
    host: str,
    at: datetime,
    score: float,
    warmup: bool = False,
    seed: int = 1,
) -> StoredAnomaly:
    """A stored event, feature vector and final fused result scoring ``score``."""
    event = parse_canonical_event(
        authentication(host_id=host, timestamp=at.isoformat(), received_at=at.isoformat())
    )
    vector = feature_vector(event.event_id, host, at, brute_force(random.Random(seed)))
    async with database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([event])
        await FeatureVectorRepository(session).store_vectors([vector])
    signals = {
        name: contribution(name, result, vector, expected_version=version(result))
        for name, result in results(vector, (score, score, score), warmup=warmup).items()
    }
    fused = fuse(vector, signals, fusion_policy())
    async with database.transaction() as session:
        row = await AnomalyResultRepository(session).store(
            fused, producer="immune-test", trace_id="c" * 32
        )
    return StoredAnomaly(row.id, event.event_id, vector)


async def final(database: Database, anomaly_id: UUID, *, trace_id: str = "d" * 32) -> FinalAnomaly:
    """The accepted final anomaly of a stored result, as the intake would produce it."""
    async with database.session() as session:
        row = await session.get(AnomalyResultRecord, anomaly_id)
    assert row is not None
    return FinalAnomaly(result=FusionResult.model_validate(row.payload), trace_id=trace_id)


async def registered_dqn(database: Database, *, name: str = "dqn", version: str = "v1") -> UUID:
    """A ``dqn`` registry row, so shadow decisions can reference a model version."""
    registry = ModelRegistry(database, MemoryStorage(), validators={})
    entry = await registry.register_training_run(
        TrainingRun(
            key=ModelKey(model_type="dqn", model_name=name, version=version),
            feature_schema_version=OBSERVATION_VERSION,
            preprocessing_version=PREPROCESSING_VERSION,
            training_dataset={},
            hyperparameters=TINY.model_dump(mode="json"),
            training_started_at=datetime.now(UTC),
        ),
        audit=AuditContext(actor="immune-test", reason="Shadow DQN test fixture"),
    )
    return entry.id


def always(action: Decision) -> DQNPolicy:
    """A DQN whose greedy choice is always ``action``."""
    return policy(network=constant_network([1.0 if name == action else 0.0 for name in ACTIONS]))


async def count(database: Database, model: type[Any]) -> int:
    """Rows of a table."""
    async with database.session() as session:
        return int((await session.execute(select(func.count()).select_from(model))).scalar_one())


async def decisions(database: Database, anomaly_id: UUID) -> list[PolicyDecisionRecord]:
    """Every decision on an anomaly, rule first."""
    async with database.session() as session:
        return list(
            (
                await session.execute(
                    select(PolicyDecisionRecord)
                    .where(PolicyDecisionRecord.anomaly_result_id == anomaly_id)
                    .order_by(PolicyDecisionRecord.policy_type.desc())
                )
            ).scalars()
        )


async def threat(database: Database, threat_id: UUID) -> ThreatRecord:
    """A threat row."""
    async with database.session() as session:
        row = await session.get(ThreatRecord, threat_id)
    assert row is not None
    return row


async def links(database: Database, threat_id: UUID) -> list[ThreatAnomalyRecord]:
    """The anomalies linked to a threat, oldest link first."""
    async with database.session() as session:
        return list(
            (
                await session.execute(
                    select(ThreatAnomalyRecord)
                    .where(ThreatAnomalyRecord.threat_id == threat_id)
                    .order_by(ThreatAnomalyRecord.created_at)
                )
            ).scalars()
        )


__all__ = [
    "StoredAnomaly",
    "always",
    "count",
    "decisions",
    "final",
    "links",
    "processor",
    "registered_dqn",
    "settings",
    "stored",
    "threat",
]
