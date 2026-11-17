"""Calibrate one network's ``weighted-mean-v6`` decision (job ``calibrate_network_fusion``).

docs/PHASE2_DEVELOPMENT_PLAN.md 2.11-c and 2.12-d. The calibration period ``CAL`` is the
network's **shadow results** of its active bundle: every stored result holds the bundle's
detector contributions, which do not depend on the operating point, so the whole decision
is replayed from them at every grid point (:func:`ml.training.fusion_calibration.calibrate`)
without running a model again. Refused when:

* fusion does not run ``weighted-mean-v6`` here, or the stored results were decided under
  another fusion version (the replay must be the decision that ran);
* the period is shorter than ``DETECTION_CALIBRATION_MIN_DAYS``, ends in the future, or
  starts before the bundle ran or less than one embargo after its training data;
* more than ``DETECTION_CALIBRATION_MAX_INCOMPLETE_SHARE`` of its vectors are incomplete.

Operator exclusions and confirmed threats leave the period; nothing else does (the danger
rules are part of the decision being calibrated). The targets follow the gates: incidents
per day at most the gate design's acceptance rate (``k_max / T``; the critical one is 0),
vector shares at ``DETECTION_CALIBRATION_VECTOR_MARGIN`` of the budgets, so the TEST's
upper bounds can pass. The ``fusion_calibration`` candidate is registered with the models
and fusion version it was measured with, and recorded with them as a new bundle; nothing
is activated.
"""

from datetime import datetime, timedelta
from typing import Any

from pydantic import JsonValue

from ml.datasets.features import DatabaseFeatureSource
from ml.training.fusion_calibration import DEFAULT_GRID, CalibrationEntry, calibrate
from ml.training.network_detectors import model_name, periods
from packages.config import DetectionLifecycleSettings, FusionSettings
from packages.control.contracts import NetworkCalibrateParams
from packages.database import Database
from packages.database.repositories.network_scope import NetworkScope
from packages.detection_lifecycle import store
from packages.detection_lifecycle.service import LifecycleConfig
from packages.detection_lifecycle.split import earliest_calibration_start
from packages.fusion.calibration import Budgets
from packages.fusion.contracts import Contribution
from packages.fusion.incidents import IncidentPolicy
from packages.fusion.known import KnownAssessment
from packages.fusion.network import KnownInput
from packages.fusion.novelty import NoveltyBaseline
from packages.fusion.policy import NETWORK_ALGORITHMS, FusionPolicy
from packages.model_registry.bundles import CALIBRATED_MODELS, CALIBRATION, DetectorBundles
from packages.model_registry.domain import AuditContext, ModelKey, TrainingRun
from packages.model_registry.service import ModelRegistry


class CalibrationRefusedError(ValueError):
    """The calibration request cannot measure the decision that runs; the message says why."""


def known_input(stored: dict[str, Any] | None) -> KnownInput | None:
    """The known-threat view a stored result was decided with (its threshold before scaling)."""
    if stored is None:
        return None
    assessment = KnownAssessment.model_validate(stored)
    return KnownInput(
        probability=assessment.probability,
        threshold=assessment.threshold,
        eligible=assessment.enforced,
        model_name=assessment.model_name,
        model_version=assessment.model_version,
        registry_version_id=assessment.registry_version_id,
    )


def targets(config: LifecycleConfig, settings: DetectionLifecycleSettings) -> Budgets:
    """Calibration targets derived from the gate designs and vector budgets."""
    margin = settings.detection_calibration_vector_margin
    return Budgets(
        vector_share={
            "medium": margin * config.vector_budgets.medium,
            "high": margin * config.vector_budgets.high,
            "critical": margin * config.vector_budgets.high,
        },
        incidents_per_day={
            level: config.plan.design(level).max_incidents / config.plan.design(level).days
            for level in ("medium", "high", "critical")
        },
    )


async def calibrate_network_fusion(
    database: Database,
    registry: ModelRegistry,
    *,
    params: NetworkCalibrateParams,
    settings: DetectionLifecycleSettings,
    fusion: FusionSettings,
    audit: AuditContext,
    now: datetime,
) -> dict[str, Any]:
    """Replay, choose, register and bundle (see the module documentation).

    Raises:
        CalibrationRefusedError: See the module documentation.
        CalibrationInfeasibleError: No grid point meets the targets (no artifact).
    """
    network = params.network_id
    if fusion.fusion_algorithm not in NETWORK_ALGORITHMS:
        raise CalibrationRefusedError(
            "calibration measures a network decision (weighted-mean-v6 or v7); fusion runs "
            f"{fusion.fusion_algorithm}"
        )
    policy = FusionPolicy.from_settings(fusion)
    config = LifecycleConfig.from_settings(settings, fusion)
    bundles = DetectorBundles(database, registry)
    bundle = await bundles.active(network)
    if bundle is None:
        raise CalibrationRefusedError("the network has no active bundle running in shadow")
    if await bundles.mode(network) == "learning":
        raise CalibrationRefusedError("the network is learning: its models do not score yet")
    if params.until > now:
        raise CalibrationRefusedError("the calibration period must have ended")
    if params.until - params.since < timedelta(days=settings.detection_calibration_min_days):
        minimum = settings.detection_calibration_min_days
        raise CalibrationRefusedError(f"the calibration period needs at least {minimum:g} days")
    keys = await bundles.member_keys(bundle)
    models = {family: key for family, key in keys.items() if family != CALIBRATION}
    forest = await registry.get_version(models["isolation_forest"])
    trained = forest.training_dataset.get("split_plan")
    if not isinstance(trained, dict) or "test_until" not in trained:
        raise CalibrationRefusedError("the bundle's models do not record their training data")
    async with database.session() as session:
        activation = await store.activation(session, network)
    if activation is None:
        raise CalibrationRefusedError("the network has no active bundle")
    earliest = earliest_calibration_start(
        datetime.fromisoformat(str(trained["test_until"])), activation.activated_at, config.embargo
    )
    if params.since < earliest:
        raise CalibrationRefusedError(
            f"the calibration period may start at {earliest.isoformat()} (after the bundle "
            "runs and one embargo after its training data)"
        )
    feature_set = forest.feature_schema_version
    vectors = await DatabaseFeatureSource(
        database, max_vectors=2_000_000, network=NetworkScope(network), complete_only=True
    ).load(since=params.since, until=params.until, feature_schema_version=feature_set)
    async with database.session() as session:
        incomplete = sum(
            (
                await store.incomplete_slots(
                    session, network, params.since, params.until, feature_set
                )
            ).values()
        )
        stored = await store.contributions(session, network, bundle.id, params.since, params.until)
        threats = await store.confirmed_threats(
            session, network, params.since, params.until, config.embargo
        )
    total = len(vectors) + incomplete
    if not total:
        raise CalibrationRefusedError("the calibration period holds no vectors")
    if incomplete / total > settings.detection_calibration_max_incomplete_share:
        raise CalibrationRefusedError(
            f"{incomplete / total:.2%} of the period's vectors are incomplete (overflowed "
            "state): fix the overload or choose another period"
        )
    versions = {version for _source, _results, version, _known in stored.values()}
    if versions - {policy.version}:
        raise CalibrationRefusedError(
            "the period's results were decided under another fusion version than this one; "
            "calibrate with the settings fusion ran with"
        )
    removed = periods(params.exclusions) + threats
    kept = [vector for vector in vectors if not any(period.covers(vector) for period in removed)]
    entries = [
        CalibrationEntry(
            vector=vector,
            source_ip=stored[vector.id][0],
            signals={
                name: Contribution.model_validate(value)  # type: ignore[misc]
                for name, value in stored[vector.id][1].items()
            },
            known=known_input(stored[vector.id][3]),
        )
        for vector in kept
        if vector.id in stored
    ]
    baseline = None
    if "novelty_baseline" in models:
        resolved = await registry.resolve_artifact(models["novelty_baseline"])
        baseline = NoveltyBaseline.model_validate_json(resolved.data)
    calibrated = {family: str(bundle.members[family]) for family in models}
    budgets = targets(config, settings)
    incidents = IncidentPolicy(
        merge_gap=timedelta(seconds=fusion.fusion_incident_merge_gap_seconds),
        max_duration=timedelta(seconds=fusion.fusion_incident_max_duration_seconds),
        activity_merge_gap=timedelta(seconds=fusion.fusion_activity_merge_gap_seconds),
    )
    artifact = calibrate(
        entries,
        policy,
        network_id=network,
        bundle_id=bundle.id,
        calibrated_models=calibrated,
        baseline=baseline,
        incidents=incidents,
        budgets=budgets,
        period_start=params.since,
        period_end=params.until,
        created_at=now,
        pick=params.pick,
        demoted_rules=tuple(params.demoted_rules),
    )
    key = ModelKey(
        model_type=CALIBRATION,
        model_name=model_name(CALIBRATION, network),
        version=params.model_version,
    )
    await registry.register_training_run(
        TrainingRun(
            key=key,
            network_id=network,
            feature_schema_version=feature_set,
            preprocessing_version="fusion-calibration-v1",
            training_dataset={
                "source": "adis.anomaly_results",
                "period": {"since": params.since.isoformat(), "until": params.until.isoformat()},
                "bundle_id": str(bundle.id),
                "vectors": len(entries),
                "without_result": len(kept) - len(entries),
                "excluded": len(vectors) - len(kept),
                "incomplete": incomplete,
            },
            hyperparameters={
                "grid": list(DEFAULT_GRID),
                "pick": params.pick,
                "budgets": budgets.model_dump(mode="json"),
                "demoted_rules": list(params.demoted_rules),
            },
            training_started_at=now,
        ),
        audit=audit,
    )
    await registry.register_model_version(
        key,
        artifact.model_dump_json().encode(),
        metadata={
            CALIBRATED_MODELS: dict[str, JsonValue](calibrated),
            "fusion_version": policy.version,
        },
        metrics={
            "operating_point": artifact.operating_point.model_dump(mode="json"),
            "grid": [row.model_dump(mode="json") for row in artifact.grid],
        },
        audit=audit,
    )
    version = await registry.mark_candidate(key, audit=audit)
    calibrated_bundle = await bundles.create(network, {**models, CALIBRATION: key}, audit=audit)
    return {
        "network_id": str(network),
        "period": {"since": params.since.isoformat(), "until": params.until.isoformat()},
        "measured_bundle_id": str(bundle.id),
        "vectors": len(entries),
        "excluded": len(vectors) - len(kept),
        "without_result": len(kept) - len(entries),
        "incomplete": incomplete,
        "fusion_version": policy.version,
        "targets": budgets.model_dump(mode="json"),
        "operating_point": artifact.operating_point.model_dump(mode="json"),
        "grid": [row.model_dump(mode="json") for row in artifact.grid],
        "calibration": {"model_name": version.model_name, "version": version.version},
        "bundle_id": str(calibrated_bundle.id),
        "next_steps": [
            "activate_detector_bundle with the calibrated bundle (still shadow)",
            "start_detection_test once allowed (one embargo after this period)",
        ],
    }
