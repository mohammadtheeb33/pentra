"""Train a network's known-threat classifier (Step 2.13, job ``train_known_threat``).

docs/PHASE2_DEVELOPMENT_PLAN.md 2.13 and pre-registration annex F. From the network's own
complete vectors of ``[since, until)``:

1. **graded labels** (:mod:`packages.known_threat.labels`): stored analyst and lab labels
   and threat verdicts; an unlabelled vector a danger rule fires on is ``weak`` (weight 0 by
   default: never a positive); an unlabelled vector of the declared clean period, outside
   exclusions and confirmed threats, is ``presumed_benign``; anything else is left out;
2. a **time split** FIT / SELECT / TEST with embargoes, a group (threat, lab run) never
   straddling a boundary (:func:`ml.training.split.split_vectors`);
3. **XGBoost** with the grade weights, early stopping on SELECT, the operating point on
   SELECT only (most recall with FPR below ``KNOWN_THREAT_FPR_MAX``);
4. **TEST**, measured separately for ``confirmed`` and ``synthetic`` positives, and the
   **added value** over the danger rules; :func:`packages.known_threat.eligibility.eligibility`
   decides whether the model may raise a level or stays shadow evidence;
5. a ``known_threat`` **candidate** of the network, its label card and verdict recorded, and,
   when the network has an active bundle, a new bundle with it (uncalibrated: the joint
   calibration must be measured again with the new member). Nothing is activated.
"""

from collections import Counter
from datetime import datetime, timedelta
from typing import Any, Final

import numpy as np

from ml.datasets.features import DatabaseFeatureSource
from ml.training.network_detectors import model_name, periods
from ml.training.split import SplitPlan, split_vectors
from packages.config import DetectionLifecycleSettings, KnownThreatSettings
from packages.control.contracts import KnownTrainParams
from packages.database import Database
from packages.database.repositories.network_scope import NetworkScope
from packages.detection_lifecycle import store as lifecycle_store
from packages.detection_lifecycle.split import InsufficientDataError
from packages.features import EventFeatureVector
from packages.fusion.danger import DangerPolicy, assess
from packages.known_threat.eligibility import EligibilityRules, HoldoutEvidence, eligibility
from packages.known_threat.labels import Label, LabelWeights, card
from packages.known_threat.model_input import matrix, schema_of
from packages.known_threat.store import network_labels
from packages.model_registry.bundles import CALIBRATION, DetectorBundles
from packages.model_registry.domain import AuditContext, ModelKey, TrainingRun
from packages.model_registry.service import ModelRegistry
from packages.supervised import (
    SupervisedModel,
    SupervisedParameters,
    Targets,
    select_operating_point,
)

FAMILY: Final = "known_threat"
SHARES: Final = (0.6, 0.2, 0.2)
"""FIT, SELECT and TEST shares of the period after the two embargoes."""


class KnownThreatRefusedError(ValueError):
    """The labels cannot train or evaluate a model; the message says what is missing."""

    def __init__(self, message: str, report: dict[str, Any]) -> None:
        super().__init__(message)
        self.report = report


def graded(
    vectors: list[EventFeatureVector],
    stored: dict[Any, Label],
    *,
    danger: DangerPolicy,
    declared: list[Any],
    excluded: list[Any],
) -> tuple[list[Label], Counter[str]]:
    """The label of every usable vector, and how many were left out and why."""
    labels: list[Label] = []
    left_out: Counter[str] = Counter()
    for vector in vectors:
        label = stored.get(vector.id)
        if label is not None:
            labels.append(label)
            continue
        group = f"vector:{vector.id}"
        if assess(danger, vector.features).signals:
            labels.append(Label(vector.id, malicious=True, grade="weak", group=group))
        elif any(period.covers(vector) for period in excluded):
            left_out["excluded_or_confirmed_threat"] += 1
        elif declared and not any(period.covers(vector) for period in declared):
            left_out["outside_declared_period"] += 1
        else:
            labels.append(Label(vector.id, malicious=False, grade="presumed_benign", group=group))
    return labels, left_out


def time_split(since: datetime, until: datetime, embargo: timedelta) -> SplitPlan:
    """FIT / SELECT / TEST of ``[since, until)`` by :data:`SHARES`, one embargo apart."""
    usable = until - since - 2 * embargo
    if usable <= 3 * embargo:
        raise InsufficientDataError(
            "the labelled period is too short for three partitions and two embargoes"
        )
    train_until = since + usable * SHARES[0]
    validation_until = train_until + embargo + usable * SHARES[1]
    return SplitPlan(
        since=since,
        train_until=train_until,
        validation_until=validation_until,
        test_until=until,
        embargo_seconds=embargo.total_seconds(),
        require_calendar_coverage=False,
    )


async def train_known_threat(
    database: Database,
    registry: ModelRegistry,
    *,
    params: KnownTrainParams,
    known: KnownThreatSettings,
    lifecycle: DetectionLifecycleSettings,
    danger: DangerPolicy,
    audit: AuditContext,
    parameters: SupervisedParameters | None = None,
) -> dict[str, Any]:
    """Label, split, fit, evaluate, register and bundle (see the module documentation).

    Raises:
        InsufficientDataError: The period is too short to split.
        KnownThreatRefusedError: A partition lacks a class the model needs.
    """
    network = params.network_id
    embargo = timedelta(seconds=lifecycle.detection_embargo_seconds)
    vectors = await DatabaseFeatureSource(
        database, max_vectors=params.max_vectors, network=NetworkScope(network), complete_only=True
    ).load(since=params.since, until=params.until, feature_schema_version=params.feature_set)
    async with database.session() as session:
        stored = await network_labels(
            session, network, params.since, params.until, params.feature_set
        )
        threats = await lifecycle_store.confirmed_threats(
            session, network, params.since, params.until, embargo
        )
    labels, left_out = graded(
        vectors,
        stored.labels,
        danger=danger,
        declared=periods(params.clean_periods),
        excluded=periods(params.exclusions) + threats,
    )
    weights = LabelWeights(
        synthetic=known.known_synthetic_label_weight,
        weak=known.known_weak_label_weight,
        presumed_benign=known.known_presumed_benign_weight,
    )
    label_card = card(labels)
    report: dict[str, Any] = {
        "network_id": str(network),
        "feature_set": params.feature_set,
        "period": {"since": params.since.isoformat(), "until": params.until.isoformat()},
        "vectors": len(vectors),
        "label_card": label_card,
        "label_conflicts": stored.conflicts,
        "left_out": dict(left_out),
        "weights": {
            "confirmed": 1.0,
            "synthetic": weights.synthetic,
            "weak": weights.weak,
            "presumed_benign": weights.presumed_benign,
        },
    }
    by_id = {label.vector_id: label for label in labels if weights.of(label.grade) > 0}
    plan = time_split(params.since, params.until, embargo)
    report["split"] = plan.model_dump(mode="json")
    usable = [vector for vector in vectors if vector.id in by_id]
    try:
        parts = split_vectors(
            usable, plan, groups={vector.id: by_id[vector.id].group for vector in usable}
        )
    except ValueError as error:
        raise KnownThreatRefusedError(
            f"cannot split the labelled period: {error}", report
        ) from None
    schema = schema_of(params.feature_set)

    def arrays(
        rows: tuple[EventFeatureVector, ...],
    ) -> tuple[Any, Any, Any, list[Label]]:
        chosen = [by_id[row.id] for row in rows]
        return (
            matrix(schema, rows),
            np.asarray([label.malicious for label in chosen], dtype=np.int8),
            np.asarray([weights.of(label.grade) for label in chosen], dtype=np.float64),
            chosen,
        )

    fit_x, fit_y, fit_w, fit_labels = arrays(parts.training)
    select_x, select_y, select_w, select_labels = arrays(parts.validation)
    test_x, _test_y, _test_w, test_labels = arrays(parts.test)
    for name, truth in (("FIT", fit_y), ("SELECT", select_y)):
        if set(np.unique(truth).tolist()) != {0, 1}:
            raise KnownThreatRefusedError(
                f"{name} needs malicious and benign labels: label more confirmed attacks "
                "or lab injections, or widen the period",
                report,
            )
    model = SupervisedModel.fit(
        schema,
        fit_x,
        fit_y,
        select_x,
        select_y,
        model_version=params.model_version,
        parameters=parameters,
        description=f"known-threat model of network {network}",
        fit_weight=fit_w,
        valid_weight=select_w,
    )
    point = select_operating_point(
        model.predict_proba(select_x),
        select_y,
        Targets(recall_min=0.0, fpr_max=known.known_threat_fpr_max, f1_min=0.0),
        objective="recall",
    )
    model = model.with_operating_point(point)
    flagged = model.predict_proba(test_x) >= point.threshold if len(test_x) else np.zeros(0, bool)

    def positives(grade: str) -> tuple[int, int, set[str], set[str]]:
        rows = [
            i for i, label in enumerate(test_labels) if label.malicious and label.grade == grade
        ]
        found = [i for i in rows if flagged[i]]
        return (
            len(rows),
            len(found),
            {test_labels[i].group for i in rows},
            {test_labels[i].group for i in found},
        )

    confirmed_rows, confirmed_found, confirmed_groups, confirmed_found_groups = positives(
        "confirmed"
    )
    synthetic_rows, synthetic_found, synthetic_groups, synthetic_found_groups = positives(
        "synthetic"
    )
    benign = [i for i, label in enumerate(test_labels) if not label.malicious]
    false_positives = sum(bool(flagged[i]) for i in benign)
    beyond_rules = sum(
        1
        for i, label in enumerate(test_labels)
        if label.malicious
        and label.grade == "confirmed"
        and flagged[i]
        and not assess(danger, parts.test[i].features).signals
    )
    trained_groups = {
        label.group
        for label in (*fit_labels, *select_labels)
        if label.malicious and label.grade == "confirmed"
    }
    verdict = eligibility(
        EligibilityRules(
            min_confirmed=known.known_threat_min_confirmed,
            min_test_confirmed=known.known_threat_min_test_confirmed,
            fpr_max=known.known_threat_fpr_max,
            min_added_share=known.known_threat_min_added_share,
        ),
        HoldoutEvidence(
            confirmed_groups_trained=len(trained_groups),
            confirmed_groups_test=len(confirmed_groups),
            negatives=len(benign),
            false_positives=false_positives,
            confirmed_positives=confirmed_rows,
            found_not_by_rules=beyond_rules,
        ),
    )
    evaluation = {
        "operating_point": point.model_dump(mode="json"),
        "partitions": {
            "fit": len(parts.training),
            "select": len(parts.validation),
            "test": len(parts.test),
            "purged": parts.purged_count,
        },
        "confirmed": {
            "vectors": confirmed_rows,
            "found": confirmed_found,
            "threats": len(confirmed_groups),
            "threats_found": len(confirmed_found_groups),
        },
        "synthetic": {
            "vectors": synthetic_rows,
            "found": synthetic_found,
            "runs": len(synthetic_groups),
            "runs_found": len(synthetic_found_groups),
        },
        "benign": {"vectors": len(benign), "false_positives": false_positives},
        "top_features": model.importance(10),
    }
    key = ModelKey(
        model_type=FAMILY, model_name=model_name(FAMILY, network), version=params.model_version
    )
    await registry.register_training_run(
        TrainingRun(
            key=key,
            network_id=network,
            feature_schema_version=params.feature_set,
            preprocessing_version="known-threat-v1",
            training_dataset={
                "source": "adis.feature_vectors",
                "split_plan": plan.model_dump(mode="json"),
                "label_card": label_card,
                "label_conflicts": stored.conflicts,
            },
            hyperparameters=model.metadata.parameters.model_dump(mode="json"),
            training_started_at=datetime.now(params.since.tzinfo),
        ),
        audit=audit,
    )
    await registry.register_model_version(
        key,
        model.to_bytes(),
        metadata={
            "known_eligible": verdict["eligible"],
            "eligibility_reasons": verdict["reasons"],
            "threshold": point.threshold,
            "label_card": label_card,
        },
        metrics={"evaluation": evaluation, "eligibility": verdict},  # type: ignore[dict-item]
        audit=audit,
    )
    version = await registry.mark_candidate(key, audit=audit)
    bundles = DetectorBundles(database, registry)
    active = await bundles.active(network)
    bundle_id = None
    if active is not None:
        members = {
            family: member
            for family, member in (await bundles.member_keys(active)).items()
            if family not in (CALIBRATION, FAMILY)
        }
        bundle_id = (await bundles.create(network, {**members, FAMILY: key}, audit=audit)).id
    return report | {
        "evaluation": evaluation,
        "eligibility": verdict,
        "model": {
            "model_name": version.model_name,
            "version": version.version,
            "id": str(version.id),
        },
        "role": "eligible: may raise levels" if verdict["eligible"] else "shadow evidence only",
        "bundle_id": None if bundle_id is None else str(bundle_id),
        "next_steps": [
            "activate_detector_bundle with the new bundle (shadow), then calibrate it again"
        ]
        if bundle_id is not None
        else ["the network has no active bundle: train its detectors first"],
    }
