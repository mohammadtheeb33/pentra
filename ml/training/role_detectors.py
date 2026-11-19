"""Train a network's detectors on entity windows, per role (Step 2.21-a).

``train_network_detectors`` with ``feature_set`` 5.0. docs/PHASE2_UNIVERSITY_PLAN.md
2.21-a. From the network's own stored windows (one per active address and tick):

1. the split is planned like every network training job, with an embargo of at least the
   longest window (6 hours of beaconing);
2. windows without a ready profile (``profile_complete`` 0: their novelty features are 0)
   are left out, then clean windows are selected (:func:`select_clean_windows`) with the window
   danger rules that raise a level (evidence-only rules exclude nothing);
3. the network's Isolation Forest and Autoencoder are trained on every kept window;
4. for each role of the network's ranges (packages/features/roles.py), its own pair is
   trained on its addresses' windows when the role has enough data: at least
   ``DETECTION_ROLE_MIN_ENTITIES`` addresses and ``DETECTION_ROLE_MIN_VECTORS`` TRAIN
   windows, every weekday and hour, and a vouched-for address for the Autoencoder. A role
   without them uses the network's models, and the report says why;
5. one bundle records the models with the ranges and roles they were trained for. Nothing
   is activated, and no novelty baseline is learnt (novelty is part of feature set 5.0).

Runs in the fusion image (the artifacts must match the runtime that loads them).
"""

import dataclasses
import logging
from collections import Counter
from pathlib import Path
from typing import Any, Final
from uuid import UUID

from ml.datasets.windows import DatabaseWindowSource, MemoryWindowSource
from ml.training import registered, registered_autoencoder
from ml.training.network_detectors import (
    NotRepresentativeError,
    durations,
    limits,
    model_name,
    periods,
)
from ml.training.split import SplitPlan, calendar_coverage
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import DetectionLifecycleSettings
from packages.control.contracts import NetworkTrainParams
from packages.database import Database
from packages.database.models import NetworkProfileRecord
from packages.detection.model import ForestParameters
from packages.detection_lifecycle import store
from packages.detection_lifecycle.clean import select_clean_windows
from packages.detection_lifecycle.split import InsufficientDataError, plan_network_split
from packages.features.roles import RoleMap
from packages.features.window_record import EntityWindowVector
from packages.features.windows import BEACON_WINDOW, FEATURE_SET_V5
from packages.fusion.danger import DangerPolicy
from packages.model_registry.bundles import DetectorBundles
from packages.model_registry.domain import AuditContext, ModelKey, ModelVersion
from packages.model_registry.service import ModelRegistry
from packages.statistical.seasonal import SEASONAL_FEATURES

logger = logging.getLogger("adis.training.roles")
FAMILIES: Final = ("isolation_forest", "autoencoder")


def role_model_name(family: str, network_id: UUID, role: str) -> str:
    """The registry name of a network's role model of ``family``."""
    return f"{model_name(family, network_id)}-{role}"


def _fallback(
    windows: list[EntityWindowVector],
    split: SplitPlan,
    cohort: tuple[str, ...],
    settings: DetectionLifecycleSettings,
) -> tuple[str | None, dict[str, Any]]:
    """Why a role uses the network's models (None: it gets its own), and what was measured."""
    train = [w for w in windows if split.since <= w.window_end < split.train_until]
    entities = {w.host_id for w in train}
    coverage = calendar_coverage(train)
    measured: dict[str, Any] = {
        "entities": len(entities),
        "train_windows": len(train),
        "weekdays": coverage.weekdays,
        "hours": coverage.hours,
        "normal_hosts": len(cohort),
    }
    if len(entities) < settings.detection_role_min_entities:
        return "ROLE_TOO_FEW_ENTITIES", measured
    if len(train) < settings.detection_role_min_vectors:
        return "ROLE_TOO_FEW_WINDOWS", measured
    if not coverage.complete:
        return "ROLE_CALENDAR_UNCOVERED", measured
    if not cohort:
        return "ROLE_NO_NORMAL_HOSTS", measured
    return None, measured


async def _train_pair(
    registry: ModelRegistry,
    windows: list[EntityWindowVector],
    *,
    keys: dict[str, ModelKey],
    split: SplitPlan,
    cohort: tuple[str, ...],
    params: NetworkTrainParams,
    audit: AuditContext,
    provenance: dict[str, Any],
    role: str | None,
    work_dir: Path | None,
    forest: ForestParameters | None,
    autoencoder: AEParameters | None,
) -> tuple[dict[str, ModelVersion], dict[str, Any]]:
    source = MemoryWindowSource(windows)
    forest_result, forest_version = await registered.train_registered(
        source,
        registry,
        key=keys["isolation_forest"],
        plan=split,
        parameters=forest or ForestParameters(),
        audit=audit,
        feature_schema_version=FEATURE_SET_V5,
        network_id=params.network_id,
        provenance=provenance,
        scope_role=role,
    )
    checkpoint = None if work_dir is None else work_dir / f"checkpoint-{role or 'network'}.pt"
    ae_result, ae_version = await registered_autoencoder.train_registered(
        source,
        registry,
        key=keys["autoencoder"],
        plan=split,
        parameters=autoencoder or AEParameters(),
        normal_policy=NormalDataPolicy(
            mode="reviewed_normal", reason=audit.reason[:512], host_ids=cohort
        ),
        audit=audit,
        checkpoint_path=checkpoint,
        feature_schema_version=FEATURE_SET_V5,
        network_id=params.network_id,
        provenance=provenance,
        scope_role=role,
    )
    versions = {"isolation_forest": forest_version, "autoencoder": ae_version}
    evaluation = {
        "isolation_forest": {"test": forest_result.test.model_dump(mode="json")},
        "autoencoder": {"test": ae_result.test.model_dump(mode="json")},
    }
    return versions, evaluation


def _models(versions: dict[str, ModelVersion]) -> dict[str, Any]:
    return {
        family: {
            "model_name": version.model_name,
            "version": version.version,
            "id": str(version.id),
            "status": version.status,
        }
        for family, version in versions.items()
    }


async def train_window_detectors(
    database: Database,
    registry: ModelRegistry,
    *,
    params: NetworkTrainParams,
    settings: DetectionLifecycleSettings,
    danger: DangerPolicy,
    lateness_seconds: float,
    audit: AuditContext,
    work_dir: Path | None = None,
    forest: ForestParameters | None = None,
    autoencoder: AEParameters | None = None,
) -> dict[str, Any]:
    """Plan, select, train per role, register and bundle (see the module documentation).

    ``danger`` is :func:`packages.detection_lifecycle.clean.window_safety_rules`;
    ``lateness_seconds`` the generator's allowed lateness (a window's ``known_at``).

    Raises:
        InsufficientDataError: The network has not collected enough windows yet.
        NotRepresentativeError: A stop condition holds and the request has no override.
        ValueError: The network is unknown, not entity-scoped, or its roles are invalid.
    """
    network = params.network_id
    if params.feature_set != FEATURE_SET_V5:
        raise ValueError("role models are trained on feature set 5.0")
    async with database.session() as session:
        profile = await session.get(NetworkProfileRecord, network)
        if profile is None:
            raise ValueError("unknown network")
        if profile.scope_mode != "entity":
            raise ValueError("feature set 5.0 exists for entity-scoped networks only")
        cidrs, assignments = list(profile.cidrs), list(profile.range_roles)
        span = await store.data_range(session, network, FEATURE_SET_V5)
    roles = RoleMap.of(cidrs, assignments)
    if not span["complete"]:
        raise InsufficientDataError("the network has no complete 5.0 windows yet")
    plain = durations(settings)
    embargo = max(plain.embargo, BEACON_WINDOW)
    plan = plan_network_split(
        span["first"], span["last"], dataclasses.replace(plain, embargo=embargo), since=params.since
    )
    split = SplitPlan.model_validate(plan.split_plan())
    loaded = await DatabaseWindowSource(
        database,
        network_id=network,
        lateness_seconds=lateness_seconds,
        max_vectors=params.max_vectors,
    ).load(since=split.since, until=split.test_until)
    windows = [w for w in loaded if w.features["profile_complete"] == 1]
    async with database.session() as session:
        incomplete = await store.incomplete_slots(
            session, network, split.since, split.train_until, FEATURE_SET_V5
        )
        threats = await store.confirmed_threats(
            session, network, split.since, split.test_until, embargo
        )
        review = await store.review_list(session, network, split.since, split.train_until)
    selection = select_clean_windows(
        windows,
        train=(split.since, split.train_until),
        declared=periods(params.clean_periods),
        exclusions=periods(params.exclusions),
        threats=threats,
        danger=danger,
        vouched_hosts=params.normal_hosts,
        limits=limits(settings),
        incomplete=incomplete,
        features=SEASONAL_FEATURES,
        review=review,
    )
    by_role = Counter(roles.role_of(w.host_id) for w in selection.kept)
    report: dict[str, Any] = {
        "network_id": str(network),
        "feature_set": FEATURE_SET_V5,
        "data": {
            "complete": span["complete"],
            "incomplete": span["incomplete"],
            "first": span["first"].isoformat(),
            "last": span["last"].isoformat(),
            "profile_incomplete": len(loaded) - len(windows),
        },
        "split": plan.split_plan(),
        "clean": selection.report,
        "confirmed_threats": [period.label for period in threats],
        "override_reason": params.override_reason,
        "scope": {
            "range_roles": roles.as_json(),
            "fingerprint": roles.fingerprint,
            "kept_windows_by_role": {
                (role or "unassigned"): count for role, count in sorted(by_role.items(), key=str)
            },
        },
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
        "scope_fingerprint": roles.fingerprint,
        "clean_selection": {
            "excluded_share": selection.report["excluded_share"],
            "by_reason": selection.report["by_reason"],
            "stops": list(selection.stops),
            "override_reason": params.override_reason,
        },
    }
    kept = list(selection.kept)
    keys = {
        family: ModelKey(
            model_type=family, model_name=model_name(family, network), version=params.model_version
        )
        for family in FAMILIES
    }
    network_versions, evaluation = await _train_pair(
        registry,
        kept,
        keys=keys,
        split=split,
        cohort=tuple(params.normal_hosts),
        params=params,
        audit=audit,
        provenance=provenance,
        role=None,
        work_dir=work_dir,
        forest=forest,
        autoencoder=autoencoder,
    )
    role_keys: dict[str, dict[str, ModelKey]] = {}
    role_reports: dict[str, Any] = {}
    for role in roles.roles:
        members = [w for w in kept if roles.role_of(w.host_id) == role]
        cohort = tuple(host for host in params.normal_hosts if roles.role_of(host) == role)
        reason, measured = _fallback(members, split, cohort, settings)
        if reason is not None:
            role_reports[role] = {"uses": "network", "reason": reason, **measured}
            continue
        keys_of_role = {
            family: ModelKey(
                model_type=family,
                model_name=role_model_name(family, network, role),
                version=params.model_version,
            )
            for family in FAMILIES
        }
        try:
            versions, measured_role = await _train_pair(
                registry,
                members,
                keys=keys_of_role,
                split=split,
                cohort=cohort,
                params=params,
                audit=audit,
                provenance={**provenance, "scope_role": role},
                role=role,
                work_dir=work_dir,
                forest=forest,
                autoencoder=autoencoder,
            )
        except ValueError as error:  # insufficient normal rows and the like
            role_reports[role] = {
                "uses": "network",
                "reason": "ROLE_TRAINING_FAILED",
                "error": str(error)[:300],
                **measured,
            }
            continue
        role_keys[role] = keys_of_role
        role_reports[role] = {
            "uses": "role",
            **measured,
            "models": _models(versions),
            "evaluation": measured_role,
        }
    bundle = await DetectorBundles(database, registry).create(
        network,
        keys,
        audit=audit,
        roles=role_keys,
        scope={"cidrs": cidrs, "range_roles": roles.as_json()},
        feature_set=FEATURE_SET_V5,
    )
    logger.info(
        "network window detectors trained",
        extra={
            "action": "network_window_detectors_trained",
            "network_id": str(network),
            "bundle_id": str(bundle.id),
            "roles": sorted(role_keys),
        },
    )
    return report | {
        "models": _models(network_versions),
        "evaluation": evaluation,
        "roles": role_reports,
        "bundle_id": str(bundle.id),
        "next_steps": [
            "activate_detector_bundle: the network's windows are decided in shadow",
            "enforcing needs a calibration of window decisions: the bundle accepts one "
            "measured with every role model, but the live calibration job of windows is "
            "not built yet",
        ],
    }
