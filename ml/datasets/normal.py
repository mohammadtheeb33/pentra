"""Explicit normal-cohort selection and traceable dataset fingerprints for AE training."""

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from uuid import UUID

from ml.training.split import FeatureSplits, SplitPlan, check_calendar_coverage, split_vectors
from packages.autoencoder.metadata import NormalDataPolicy
from packages.features.window_record import AnyFeatureVector


def fingerprint(records: Sequence[AnyFeatureVector]) -> str:
    """Hash canonical content in chronological split order, without storing telemetry copies."""
    digest = hashlib.sha256()
    for record in records:
        digest.update(
            json.dumps(
                record.model_dump(mode="json"), sort_keys=True, separators=(",", ":")
            ).encode()
        )
        digest.update(b"\n")
    return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class NormalSelection:
    """Normal optimization/calibration cohorts plus untouched chronological evaluation splits."""

    splits: FeatureSplits[AnyFeatureVector]
    training: tuple[AnyFeatureVector, ...]
    validation: tuple[AnyFeatureVector, ...]
    labels_sha256: str | None


def select_normal(
    records: Sequence[AnyFeatureVector],
    plan: SplitPlan,
    policy: NormalDataPolicy,
    labels: Mapping[UUID, int] | None,
) -> NormalSelection:
    """Use supplied 0=normal labels or an explicit reviewed host/time cohort; never guess."""
    policy = NormalDataPolicy.model_validate(policy.model_dump())
    splits = split_vectors(records, plan)
    label_hash = None
    if policy.mode == "labels":
        if (
            labels is None
            or set(labels) != {row.id for row in records}
            or any(type(value) is not int or value not in (0, 1) for value in labels.values())
        ):
            raise ValueError(
                "external labels must exactly cover dataset vector IDs with integer 0/1"
            )
        label_hash = hashlib.sha256(
            json.dumps({str(key): value for key, value in labels.items()}, sort_keys=True).encode()
        ).hexdigest()
        training = tuple(row for row in splits.training if labels[row.id] == 0)
        validation = tuple(row for row in splits.validation if labels[row.id] == 0)
    else:
        if labels is not None:
            raise ValueError("supplied labels require labeled selection; they may not be ignored")
        training = tuple(row for row in splits.training if row.host_id in policy.host_ids)
        validation = tuple(row for row in splits.validation if row.host_id in policy.host_ids)
    check_calendar_coverage(training, plan)  # the rows actually fitted
    return NormalSelection(splits, training, validation, label_hash)
