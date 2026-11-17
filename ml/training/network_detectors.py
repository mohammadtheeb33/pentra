"""Train one network's detector bundle candidates (Step 2.12-b, job ``train_network_detectors``).

docs/PHASE2_DEVELOPMENT_PLAN.md 2.12-b/c. From the network's own stored vectors only:

1. the split is planned from the network's data (:func:`plan_network_split`): TRAIN, VAL
   and the trainers' held-out partition, each one embargo apart;
2. clean vectors are selected (:func:`select_clean`): operator declarations, confirmed
   threats and the fixed safety rules exclude; earlier detectors' scores only order the
   review list. A stop condition ends the job (``BASELINE_NOT_REPRESENTATIVE``) unless the
   request carries a written override;
3. the novelty baseline (TRAIN), Isolation Forest and Autoencoder (TRAIN, VAL and held-out)
   are trained on the clean vectors and registered as **candidates of that network**;
4. they are recorded as one detector bundle. Nothing is activated: an administrator
   activates the bundle (shadow) in a separate job, with a reason.

Runs in the fusion image (the artifacts must match the runtime that loads them).
"""

import logging
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final
from uuid import UUID

from ml.datasets.features import DatabaseFeatureSource, MemoryFeatureSource
from ml.training import registered, registered_autoencoder
from ml.training.novelty_baseline import learn
from ml.training.split import SplitPlan
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import DetectionLifecycleSettings
from packages.control.contracts import NetworkTrainParams, PeriodParam
from packages.database import Database
from packages.database.repositories.network_scope import NetworkScope
from packages.detection.model import ForestParameters
from packages.detection_lifecycle import store
from packages.detection_lifecycle.clean import CleanLimits, Period, select_clean
from packages.detection_lifecycle.split import (
    InsufficientDataError,
    SplitDurations,
    plan_network_split,
)
from packages.features.windows import FEATURE_SET_V5
from packages.fusion.danger import DangerPolicy
from packages.fusion.novelty import novelty_features
from packages.model_registry.bundles import DetectorBundles
from packages.model_registry.domain import AuditContext, ModelKey, ModelVersion, TrainingRun
from packages.model_registry.service import ModelRegistry

logger = logging.getLogger("adis.training.network")
SHORT_NAMES: Final = {
    "isolation_forest": "if",
    "autoencoder": "ae",
    "novelty_baseline": "novelty",
    "fusion_calibration": "calibration",
    "known_threat": "known",
}


class NotRepresentativeError(ValueError):
    """``BASELINE_NOT_REPRESENTATIVE``: the clean TRAIN data would not represent the network."""

    def __init__(self, message: str, report: dict[str, Any]) -> None:
        super().__init__(message)
        self.report = report


def model_name(family: str, network_id: UUID) -> str:
    """The registry name of a network's model of ``family`` (unique per network)."""
    return f"{SHORT_NAMES[family]}-{network_id.hex}"


def periods(values: Sequence[PeriodParam]) -> list[Period]:
    """Request periods as selection periods."""
    return [
        Period(since=value.since, until=value.until, host_id=value.host_id, label=value.label)
        for value in values
    ]


def durations(settings: DetectionLifecycleSettings) -> SplitDurations:
    """The training job's partition lengths."""
    return SplitDurations(
        train=timedelta(days=settings.detection_train_days),
        validation=timedelta(days=settings.detection_validation_days),
        holdout=timedelta(days=settings.detection_holdout_days),
        embargo=timedelta(seconds=settings.detection_embargo_seconds),
    )


def limits(settings: DetectionLifecycleSettings) -> CleanLimits:
    """The clean selection's stop conditions."""
    return CleanLimits(
        max_excluded_share=settings.detection_max_excluded_share,
        max_slot_loss=settings.detection_max_slot_loss,
        max_host_loss=settings.detection_max_host_loss,
        max_rule_share=settings.detection_max_rule_share,
    )


async def _register_baseline(
    registry: ModelRegistry,
    key: ModelKey,
    *,
    network_id: UUID,
    source: MemoryFeatureSource,
    split: SplitPlan,
    params: NetworkTrainParams,
    provenance: dict[str, Any],
    audit: AuditContext,
) -> ModelVersion:
    await registry.register_training_run(
        TrainingRun(
            key=key,
            network_id=network_id,
            feature_schema_version=params.feature_set,
            preprocessing_version="novelty-baseline-v1",
            training_dataset={
                "source": "adis.feature_vectors",
                "period": {
                    "since": split.since.isoformat(),
                    "until": split.train_until.isoformat(),
                },
                **provenance,
            },
            hyperparameters={"budgets": list(params.novelty_budgets)},
            training_started_at=datetime.now(UTC),
        ),
        audit=audit,
    )
    try:
        baseline = await learn(
            source,
            since=split.since,
            until=split.train_until,
            feature_set_version=params.feature_set,
            budgets=params.novelty_budgets,
        )
    except Exception as error:
        await registry.mark_failed(
            key,
            audit=AuditContext(
                actor=audit.actor, reason=f"baseline failed: {type(error).__name__}"
            ),
        )
        raise
    await registry.register_model_version(
        key,
        baseline.model_dump_json().encode(),
        metadata={"baseline_sha256": baseline.sha256},
        metrics={
            "reference_rows": baseline.reference_rows,
            "calibration_rows": baseline.calibration_rows,
            "thresholds": list(baseline.thresholds),
        },
        audit=audit,
    )
    return await registry.mark_candidate(key, audit=audit)


async def train_network_detectors(
    database: Database,
    registry: ModelRegistry,
    *,
    params: NetworkTrainParams,
    settings: DetectionLifecycleSettings,
    danger: DangerPolicy,
    audit: AuditContext,
    work_dir: Path | None = None,
    forest: ForestParameters | None = None,
    autoencoder: AEParameters | None = None,
) -> dict[str, Any]:
    """Plan, select, train, register and bundle (see the module documentation).

    Raises:
        InsufficientDataError: The network has not collected enough data yet.
        NotRepresentativeError: A stop condition holds and the request has no override.
    """
    network = params.network_id
    if params.feature_set == FEATURE_SET_V5:
        raise ValueError("feature set 5.0 is trained by ml.training.role_detectors")
    embargo = timedelta(seconds=settings.detection_embargo_seconds)
    async with database.session() as session:
        span = await store.data_range(session, network, params.feature_set)
    if not span["complete"]:
        raise InsufficientDataError(f"the network has no complete {params.feature_set} vectors yet")
    plan = plan_network_split(span["first"], span["last"], durations(settings), since=params.since)
    split = SplitPlan.model_validate(plan.split_plan())
    vectors = await DatabaseFeatureSource(
        database,
        max_vectors=params.max_vectors,
        network=NetworkScope(network),
        complete_only=True,
    ).load(since=split.since, until=split.test_until, feature_schema_version=params.feature_set)
    async with database.session() as session:
        incomplete = await store.incomplete_slots(
            session, network, split.since, split.train_until, params.feature_set
        )
        threats = await store.confirmed_threats(
            session, network, split.since, split.test_until, embargo
        )
        review = await store.review_list(session, network, split.since, split.train_until)
    selection = select_clean(
        vectors,
        train=(split.since, split.train_until),
        declared=periods(params.clean_periods),
        exclusions=periods(params.exclusions),
        threats=threats,
        danger=danger,
        vouched_hosts=params.normal_hosts,
        limits=limits(settings),
        incomplete=incomplete,
        features=novelty_features(params.feature_set),
        review=review,
    )
    report: dict[str, Any] = {
        "network_id": str(network),
        "feature_set": params.feature_set,
        "data": {
            "complete": span["complete"],
            "incomplete": span["incomplete"],
            "first": span["first"].isoformat(),
            "last": span["last"].isoformat(),
        },
        "split": plan.split_plan(),
        "clean": selection.report,
        "confirmed_threats": [period.label for period in threats],
        "override_reason": params.override_reason,
    }
    if not selection.representative and params.override_reason is None:
        codes = ", ".join(stop["code"] for stop in selection.stops)
        raise NotRepresentativeError(
            f"BASELINE_NOT_REPRESENTATIVE ({codes}): review the exclusion report, fix the "
            "exclusions or continue with a written override",
            report,
        )
    provenance: dict[str, Any] = {
        "network_id": str(network),
        "clean_selection": {
            "excluded_share": selection.report["excluded_share"],
            "by_reason": selection.report["by_reason"],
            "stops": list(selection.stops),
            "override_reason": params.override_reason,
        },
    }
    source = MemoryFeatureSource(selection.kept)
    keys = {
        family: ModelKey(
            model_type=family, model_name=model_name(family, network), version=params.model_version
        )
        for family in ("novelty_baseline", "isolation_forest", "autoencoder")
    }
    versions: dict[str, ModelVersion] = {}
    versions["novelty_baseline"] = await _register_baseline(
        registry,
        keys["novelty_baseline"],
        network_id=network,
        source=source,
        split=split,
        params=params,
        provenance=provenance,
        audit=audit,
    )
    forest_result, versions["isolation_forest"] = await registered.train_registered(
        source,
        registry,
        key=keys["isolation_forest"],
        plan=split,
        parameters=forest or ForestParameters(),
        audit=audit,
        feature_schema_version=params.feature_set,
        network_id=network,
        provenance=provenance,
    )
    ae_result, versions["autoencoder"] = await registered_autoencoder.train_registered(
        source,
        registry,
        key=keys["autoencoder"],
        plan=split,
        parameters=autoencoder or AEParameters(),
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal", reason=audit.reason[:512], host_ids=tuple(params.normal_hosts)
        ),
        audit=audit,
        checkpoint_path=None if work_dir is None else work_dir / "checkpoint.pt",
        feature_schema_version=params.feature_set,
        network_id=network,
        provenance=provenance,
    )
    bundle = await DetectorBundles(database, registry).create(network, keys, audit=audit)
    logger.info(
        "network detectors trained",
        extra={
            "action": "network_detectors_trained",
            "network_id": str(network),
            "bundle_id": str(bundle.id),
        },
    )
    return report | {
        "models": {
            family: {
                "model_name": version.model_name,
                "version": version.version,
                "id": str(version.id),
                "status": version.status,
            }
            for family, version in versions.items()
        },
        "evaluation": {
            "isolation_forest": {"test": forest_result.test.model_dump(mode="json")},
            "autoencoder": {"test": ae_result.test.model_dump(mode="json")},
        },
        "bundle_id": str(bundle.id),
        "next_steps": [
            "activate_detector_bundle: the network runs the bundle in shadow",
            "after the calibration period: calibrate_network_fusion",
        ],
    }
