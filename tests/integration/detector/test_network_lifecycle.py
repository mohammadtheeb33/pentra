"""A network's detection lifecycle on a real PostgreSQL (Step 2.12).

Time is simulated: the network's data lies in the past and the bundles' activation times
are moved back with it, so the embargoes, the single-look gates and the promotion rules
are exercised end to end without waiting for days.
"""

import random
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from sqlalchemy import func, select, text

from ml.training.network_calibration import calibrate_network_fusion
from ml.training.network_detectors import NotRepresentativeError, train_network_detectors
from packages.autoencoder.metadata import AEParameters
from packages.config import DetectionLifecycleSettings, FusionSettings
from packages.control.contracts import NetworkCalibrateParams, NetworkTrainParams, PeriodParam
from packages.database import Database
from packages.database.models import ModelVersionRecord
from packages.database.repositories import FeatureVectorRepository, SecurityEventRepository
from packages.database.repositories.anomaly_results import AnomalyResultRepository
from packages.detection_lifecycle.clean import safety_rules
from packages.detection_lifecycle.service import (
    DetectionLifecycle,
    LifecycleConfig,
    LifecycleError,
)
from packages.events.canonical import parse_canonical_event
from packages.features import EventFeatureVector, FeatureVectorV3
from packages.fusion.calibration import FusionCalibration
from packages.fusion.engine import fuse_network
from packages.fusion.network import DecisionContext, OperatingPoint
from packages.fusion.novelty import NoveltyBaseline
from packages.fusion.policy import FusionPolicy
from packages.model_registry.autoencoder import AutoencoderValidator
from packages.model_registry.bundles import DetectorBundles
from packages.model_registry.detection_artifacts import (
    FusionCalibrationValidator,
    KnownThreatValidator,
    NoveltyBaselineValidator,
)
from packages.model_registry.domain import (
    AuditContext,
    JsonObject,
    ModelKey,
    ModelVersion,
    TrainingRun,
)
from packages.model_registry.isolation_forest import IsolationForestValidator
from packages.model_registry.service import ModelRegistry
from tests.integration.database.test_network_scope_migration import _network
from tests.unit.events.canonical.samples import network
from tests.unit.fusion.test_novelty import clean_values, inputs
from tests.unit.model_registry.helpers import MemoryStorage

pytestmark = pytest.mark.integration

FUSION = FusionSettings(fusion_algorithm="weighted-mean-v6")
POLICY = FusionPolicy.from_settings(FUSION)
LIFECYCLE = DetectionLifecycleSettings()
AUDIT = AuditContext(actor="admin@example.test", reason="integration test of the lifecycle")
DAY, HOUR = timedelta(days=1), timedelta(hours=1)
T0 = (datetime.now(UTC) - timedelta(days=60)).replace(hour=0, minute=0, second=0, microsecond=0)
QUIET: dict[str, int | float] = {
    "failed_logins_1m": 0,
    "failed_logins_5m": 0,
    "successful_logins_5m": 1,
    "unique_source_ips_5m": 2,
    "unique_destination_ports_5m": 5,
    "connection_count_1m": 12,
    "connection_count_5m": 48,
    "bytes_sent_5m": 1_000_000,
    "bytes_received_5m": 3_000_000,
    "process_spawn_count_5m": 2,
    "unique_processes_5m": 2,
    "event_rate": 5.0,
    "failed_logins_external_5m": 0,
    "failed_login_usernames_5m": 0,
    "login_failure_ratio_5m": 0.0,
    "external_connection_count_5m": 15,
    "external_inbound_ports_5m": 0,
    "external_bytes_sent_5m": 300_000,
    "unique_destination_ips_5m": 6,
    "dominant_signature_connections_1m": 3,
    "unique_destination_ports_1m": 2,
    "unique_destination_ips_1m": 3,
}
"""A central, quiet vector: novelty never fires on it."""


def scan(ports: int) -> dict[str, int | float]:
    """A port scan with empty connections (the PORT_SCAN rule)."""
    return QUIET | {
        "unique_destination_ports_5m": ports,
        "connection_count_5m": ports,
        "bytes_sent_5m": 0,
        "bytes_received_5m": 0,
    }


def test_the_quiet_vector_has_every_feature() -> None:
    assert set(QUIET) == set(clean_values(random.Random(0)))


async def collect(
    database: Database,
    net: UUID,
    start: datetime,
    end: datetime,
    *,
    per_hour: int,
    values: Callable[[datetime, random.Random], dict[str, int | float]] | None = None,
) -> list[EventFeatureVector]:
    """Stored flow events of ``net`` and their 3.0 vectors, ``per_hour`` an hour."""
    rng = random.Random(start.isoformat())
    step = HOUR / per_hour
    events, vectors = [], []
    at, index = start, 0
    while at < end:
        event = parse_canonical_event(
            network(
                timestamp=at.isoformat(),
                received_at=at.isoformat(),
                host_id="sensor",
                src_ip=f"10.0.0.{index % 16 + 1}",
            )
        )
        features = clean_values(rng) if values is None else values(at, rng)
        events.append(event)
        vectors.append(
            EventFeatureVector.from_vector(
                event.event_id,
                FeatureVectorV3(
                    host_id="sensor",
                    as_of=at,
                    known_at=at,
                    hour_of_day=at.hour,
                    day_of_week=at.weekday(),
                    **features,  # type: ignore[arg-type]
                ),
            )
        )
        at, index = at + step, index + 1
    for first in range(0, len(events), 1_000):
        chunk = events[first : first + 1_000]
        async with database.transaction() as session:
            await SecurityEventRepository(session).store_events_batch(chunk)
            await session.execute(
                text("UPDATE adis.security_events SET network_id = :n WHERE event_id = ANY(:ids)"),
                {"n": net, "ids": [event.event_id for event in chunk]},
            )
            batch = vectors[first : first + 1_000]
            await FeatureVectorRepository(session).store_vectors(
                batch, {vector.id: net for vector in batch}
            )
    return vectors


async def decide(
    database: Database, vectors: list[EventFeatureVector], context: DecisionContext
) -> None:
    """Store what fusion ``v6`` decides for ``vectors`` in ``context``."""
    async with database.transaction() as session:
        repository = AnomalyResultRepository(session)
        for vector in vectors:
            result = fuse_network(vector, inputs(vector), POLICY, context=context)
            await repository.store(result, producer="fusion", trace_id="a" * 32)


async def activated_at(database: Database, net: UUID, moment: datetime) -> None:
    """Move the active bundle's activation time (simulated time)."""
    async with database.transaction() as session:
        await session.execute(
            text("UPDATE adis.network_active_bundles SET activated_at = :at WHERE network_id = :n"),
            {"at": moment, "n": net},
        )


def quiet_except(scans: dict[datetime, int]) -> Callable[[datetime, random.Random], dict]:  # type: ignore[type-arg]
    def values(at: datetime, _rng: random.Random) -> dict[str, int | float]:
        return scan(scans[at]) if at in scans else QUIET

    return values


def real_registry(database: Database) -> ModelRegistry:
    return ModelRegistry(
        database,
        MemoryStorage(),
        validators={
            "isolation_forest": IsolationForestValidator(),
            "autoencoder": AutoencoderValidator(),
            "novelty_baseline": NoveltyBaselineValidator(),
            "fusion_calibration": FusionCalibrationValidator(),
            "known_threat": KnownThreatValidator(),
        },
    )


async def test_a_network_goes_from_learning_to_enforcing(migrated_database: Database) -> None:
    database = migrated_database
    net = await _network(database)
    registry = real_registry(database)
    bundles = DetectorBundles(database, registry)
    lifecycle = DetectionLifecycle(
        database, bundles, LifecycleConfig.from_settings(LIFECYCLE, FUSION)
    )
    await collect(database, net, T0, T0 + 11 * DAY + HOUR, per_hour=4)
    train = NetworkTrainParams(
        network_id=net, model_version="v1", normal_hosts=["sensor"], feature_set="3.0"
    )
    # A declared period that loses most of the week stops training before any model exists.
    with pytest.raises(NotRepresentativeError, match="BASELINE_NOT_REPRESENTATIVE") as stopped:
        await train_network_detectors(
            database,
            registry,
            params=train.model_copy(
                update={"clean_periods": [PeriodParam(since=T0, until=T0 + 2 * DAY)]}
            ),
            settings=LIFECYCLE,
            danger=safety_rules(FUSION),
            audit=AUDIT,
        )
    assert "SLOT_LOSS" in {stop["code"] for stop in stopped.value.report["clean"]["stops"]}
    async with database.session() as session:
        assert await session.scalar(select(func.count()).select_from(ModelVersionRecord)) == 0

    trained = await train_network_detectors(
        database,
        registry,
        params=train,
        settings=LIFECYCLE,
        danger=safety_rules(FUSION),
        audit=AUDIT,
        autoencoder=AEParameters(epochs=3),
    )
    assert trained["clean"]["representative"]
    assert {model["status"] for model in trained["models"].values()} == {"candidate"}
    first = await bundles.get(UUID(trained["bundle_id"]))
    keys = await bundles.member_keys(first)
    for key in keys.values():
        assert (await registry.get_version(key)).network_id == net
    assert await bundles.active(net) is None  # training activates nothing

    await lifecycle.activate_bundle(net, first.id, audit=AUDIT)
    await lifecycle.set_mode(net, "shadow", audit=AUDIT, now=T0 + 11 * DAY + 2 * HOUR)
    await activated_at(database, net, T0 + 11 * DAY + 2 * HOUR)
    baseline = NoveltyBaseline.model_validate_json(
        (await registry.resolve_artifact(keys["novelty_baseline"])).data
    )
    calibration_period = await collect(
        database, net, T0 + 13 * DAY, T0 + 15 * DAY, per_hour=4, values=quiet_except({})
    )
    await decide(
        database,
        calibration_period,
        DecisionContext(
            network_id=net, requested_mode="shadow", bundle_id=first.id, novelty_baseline=baseline
        ),
    )
    calibrated = await calibrate_network_fusion(
        database,
        registry,
        params=NetworkCalibrateParams(
            network_id=net, model_version="v1", since=T0 + 13 * DAY, until=T0 + 15 * DAY
        ),
        settings=LIFECYCLE,
        fusion=FUSION,
        audit=AUDIT,
        now=T0 + 15 * DAY + HOUR,
    )
    assert calibrated["vectors"] == len(calibration_period)
    assert calibrated["fusion_version"] == POLICY.version
    second = await bundles.get(UUID(calibrated["bundle_id"]))
    assert second.calibrated
    assert {f: v for f, v in second.members.items() if f != "fusion_calibration"} == first.members

    await lifecycle.activate_bundle(net, second.id, audit=AUDIT)
    await activated_at(database, net, T0 + 15 * DAY + 2 * HOUR)
    with pytest.raises(LifecycleError, match="may start"):
        await lifecycle.start_test(net, audit=AUDIT, now=T0 + 15 * DAY + 3 * HOUR)
    started = await lifecycle.start_test(net, audit=AUDIT, now=T0 + 16 * DAY)
    assert started["attempt"] == 1
    assert started["plan"]["high"] == {"level": "high", "days": 5, "max_incidents": 1}

    second_keys = await bundles.member_keys(second)
    artifact = FusionCalibration.model_validate_json(
        (await registry.resolve_artifact(second_keys["fusion_calibration"])).data
    )
    measured = await collect(
        database,
        net,
        T0 + 16 * DAY,
        T0 + 21 * DAY + 12 * HOUR,
        per_hour=30,
        values=quiet_except({}),
    )
    await decide(
        database,
        measured,
        DecisionContext(
            network_id=net,
            requested_mode="shadow",
            bundle_id=second.id,
            calibration_id=(await registry.get_version(second_keys["fusion_calibration"])).id,
            operating_point=artifact.operating_point,
            novelty_baseline=baseline,
        ),
    )
    early = await lifecycle.evaluate(net, audit=AUDIT, now=T0 + 18 * DAY)
    assert early["verdicts"] == {"medium": "pending", "high": "pending", "critical": "pending"}
    with pytest.raises(LifecycleError, match="have not passed"):
        await lifecycle.set_mode(net, "enforcing", audit=AUDIT, now=T0 + 18 * DAY)

    look = await lifecycle.evaluate(net, audit=AUDIT, now=T0 + 21 * DAY + 6 * HOUR)
    assert look["verdicts"] == {"medium": "passed", "high": "passed", "critical": "pending"}
    assert look["gates"]["medium"]["incidents"]["observed"] == 0
    assert look["hour_coverage"]["high"] == 1.0
    assert look["gates"]["high"]["vectors"]["upper"] <= 0.001
    moved = await lifecycle.set_mode(net, "enforcing", audit=AUDIT, now=T0 + 21 * DAY + 6 * HOUR)
    assert (moved["from"], moved["to"]) == ("shadow", "enforcing")
    with pytest.raises(LifecycleError, match="still running or passed"):
        await lifecycle.start_test(net, audit=AUDIT, now=T0 + 22 * DAY)
    watched = await lifecycle.monitor(net, audit=AUDIT, now=T0 + 22 * DAY)
    assert watched["monitored"]
    assert not watched["sustained"]
    assert await bundles.mode(net) == "enforcing"


# --- the gate rules on a bundle with stand-in models --------------------------------


class _Accepting:
    def validate(self, data: bytes, entry: ModelVersion) -> None:
        if not data:
            raise ValueError("empty artifact")


async def _stand_in(
    registry: ModelRegistry,
    family: str,
    net: UUID,
    *,
    metadata: JsonObject | None = None,
    dataset: JsonObject | None = None,
) -> ModelKey:
    key = ModelKey(model_type=family, model_name=f"{family}-x", version="v1")
    await registry.register_training_run(
        TrainingRun(
            key=key,
            network_id=net,
            feature_schema_version="3.0",
            preprocessing_version="test-1.0",
            training_dataset={"source": "test", **(dataset or {})},
            hyperparameters={},
            training_started_at=datetime.now(UTC),
        ),
        audit=AUDIT,
    )
    await registry.register_model_version(
        key,
        b"artifact",
        metadata=metadata or {},
        metrics={},
        audit=AUDIT,
    )
    await registry.mark_candidate(key, audit=AUDIT)
    return key


async def test_a_failed_gate_blocks_enforcing_and_forces_a_longer_design(
    migrated_database: Database,
) -> None:
    database = migrated_database
    net = await _network(database)
    registry = ModelRegistry(
        database,
        MemoryStorage(),
        validators={
            family: _Accepting()
            for family in ("isolation_forest", "autoencoder", "fusion_calibration")
        },
    )
    bundles = DetectorBundles(database, registry)
    lifecycle = DetectionLifecycle(
        database, bundles, LifecycleConfig.from_settings(LIFECYCLE, FUSION)
    )
    forest = await _stand_in(registry, "isolation_forest", net)
    encoder = await _stand_in(registry, "autoencoder", net)
    models: JsonObject = {
        family: str((await registry.get_version(key)).id)
        for family, key in (("isolation_forest", forest), ("autoencoder", encoder))
    }
    calibration = await _stand_in(
        registry,
        "fusion_calibration",
        net,
        metadata={"calibrated_models": models, "fusion_version": POLICY.version},
        dataset={"period": {"since": T0.isoformat(), "until": (T0 + 2 * DAY).isoformat()}},
    )
    bundle = await bundles.create(
        net,
        {"isolation_forest": forest, "autoencoder": encoder, "fusion_calibration": calibration},
        audit=AUDIT,
    )
    await lifecycle.activate_bundle(net, bundle.id, audit=AUDIT)
    await lifecycle.set_mode(net, "shadow", audit=AUDIT, now=T0 + 2 * DAY)
    await activated_at(database, net, T0 + 2 * DAY)
    await lifecycle.start_test(net, audit=AUDIT, now=T0 + 3 * DAY)
    with pytest.raises(LifecycleError, match="still running"):
        await lifecycle.start_test(net, audit=AUDIT, now=T0 + 3 * DAY + HOUR)
    scans = {T0 + 3 * DAY + 5 * HOUR: 200, T0 + 4 * DAY + 5 * HOUR: 200}  # two high incidents
    vectors = await collect(
        database, net, T0 + 3 * DAY, T0 + 5 * DAY, per_hour=6, values=quiet_except(scans)
    )
    await decide(
        database,
        vectors,
        DecisionContext(
            network_id=net,
            requested_mode="shadow",
            bundle_id=bundle.id,
            operating_point=OperatingPoint(scale=0.5),
        ),
    )
    result = await lifecycle.evaluate(net, audit=AUDIT, now=T0 + 5 * DAY)
    assert result["verdicts"]["high"] == "failed"  # early failure: 2 > 1 before day 5
    assert result["verdicts"]["medium"] == "pending"
    assert result["newly_failed"] == ["high"]
    with pytest.raises(LifecycleError, match="have not passed"):
        await lifecycle.set_mode(net, "enforcing", audit=AUDIT, now=T0 + 5 * DAY)
    retry = await lifecycle.start_test(net, audit=AUDIT, now=T0 + 6 * DAY)
    assert retry["attempt"] == 2
    assert retry["plan"]["high"] == {"level": "high", "days": 7, "max_incidents": 2}
    assert retry["plan"]["critical"] == {"level": "critical", "days": 21, "max_incidents": 0}
