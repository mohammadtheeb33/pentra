"""Ground-truth labels, calibration targets and measured calibrations (no I/O).

A label says whether an observation point of a host was part of an attack. Labels are
operator ground truth: they arrive through a trusted channel (``ml.datasets.labels``),
never inside telemetry, so a client can never label its own events benign.

A calibration answers, for one fusion version and one exact set of detectors: *from which
final anomaly score may each response tier act, so that on labelled benign observations
its false-positive rate stays below the operator's target with the stated confidence?*
"""

import hashlib
import json
from collections.abc import Mapping
from itertools import pairwise
from typing import Annotated, Final, Literal, Self
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, JsonValue, StrictInt, model_validator

from packages.events.canonical.v1 import Identifier
from packages.response.contracts import RESPONSE_TIERS, ResponseTier

LabelValue = Literal["malicious", "benign"]
LabelSource = Literal["lab_scenario", "analyst", "dataset"]
"""Where ground truth came from: injected lab attacks, analyst verdicts or a dataset."""
CalibrationEnvironment = Literal["lab", "staging", "production"]
"""Where the labelled traffic was observed. A calibration only authorizes that environment."""
CALIBRATION_VERSION: Final = "cp-fpr-v1"
"""One-sided Clopper-Pearson upper bound on the false-positive rate at each threshold,
treating every benign observation as an independent sample (kept for samples without an
independence unit and for calibrations stored before ``cp-fpr-v2``)."""
UNIT_CALIBRATION_VERSION: Final = "cp-fpr-v2"
"""The same bound over independence units (by default one host for one UTC hour): the
share of benign units in which any observation reaches the threshold. Consecutive
observations of a host share their feature windows, so they are not independent samples;
Phase 7 measured ``cp-fpr-v1`` bounds exceeded on every locked test (ADIS-P7-001)."""
CalibrationVersion = Literal["cp-fpr-v1", "cp-fpr-v2"]
Unit = Annotated[str, Field(min_length=1, max_length=255)]

Probability = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
Score = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
Scenario = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
Reference = Annotated[str, Field(min_length=1, max_length=255, pattern=r"^[\x21-\x7e]+$")]
Actor = Annotated[str, Field(min_length=1, max_length=255)]


class EventLabel(BaseModel):
    """Ground truth for one stored security event.

    ``malicious`` means the observation point is inside an attack on the host: the event
    itself is attack activity, or it falls within the feature window of attack activity
    on the same host. A vector computed then describes the attack, whatever the event.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)
    event_id: UUID
    host_id: Identifier
    label: LabelValue
    scenario: Scenario
    source: LabelSource
    source_ref: Reference


class LabelledScore(BaseModel):
    """One final anomaly score of a labelled event (a calibration sample).

    ``unit`` names the sample's independence unit (``cp-fpr-v2``): observations of one
    unit are counted together, as one benign unit that does or does not reach a threshold.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    event_id: UUID
    score: Score
    label: LabelValue
    unit: Unit | None = None


def _default_false_positive_rates() -> dict[ResponseTier, float]:
    return {"rate_limit": 0.02, "block": 0.01, "isolate": 0.005}


class CalibrationTargets(BaseModel):
    """What the operator requires before a tier may act on its own.

    ``max_false_positive_rate`` bounds, per tier, the share of labelled benign observations
    whose score reaches the tier's threshold; the bound is the upper end of a one-sided
    ``confidence`` interval, so small samples cannot pass by luck. With zero false
    positives, the bound is about ``3 / benign`` at 95 %: a target of 0.01 needs at least
    about 300 labelled benign observations.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    max_false_positive_rate: dict[ResponseTier, Annotated[float, Field(gt=0, le=0.5)]] = Field(
        default_factory=_default_false_positive_rates
    )
    confidence: Annotated[float, Field(ge=0.5, le=0.999)] = 0.95
    min_benign: Annotated[StrictInt, Field(ge=1)] = 100
    min_malicious: Annotated[StrictInt, Field(ge=1)] = 30

    @model_validator(mode="after")
    def _every_tier(self) -> Self:
        if set(self.max_false_positive_rate) != set(RESPONSE_TIERS):
            raise ValueError("a target is required for rate_limit, block and isolate")
        rates = [self.max_false_positive_rate[tier] for tier in RESPONSE_TIERS]
        if any(later > earlier for earlier, later in pairwise(rates)):
            raise ValueError("a more disruptive tier may not tolerate more false positives")
        return self


class TierCalibration(BaseModel):
    """The measured threshold of one tier, or why there is none."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    tier: ResponseTier
    target_false_positive_rate: float
    threshold: Score | None
    reason: Literal[
        "calibrated", "insufficient_samples", "target_unreachable", "lower_tier_uncalibrated"
    ]
    benign: StrictInt
    false_positives: StrictInt
    false_positive_rate: Probability
    false_positive_rate_upper: Probability
    """``cp-fpr-v1``: over benign observations; ``cp-fpr-v2``: over benign units."""
    malicious: StrictInt
    true_positives: StrictInt
    recall: Probability
    benign_units: StrictInt | None = None
    """``cp-fpr-v2``: benign independence units."""
    false_positive_units: StrictInt | None = None
    """``cp-fpr-v2``: benign units with an observation at or above the threshold."""

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.threshold is None) != (self.reason != "calibrated"):
            raise ValueError("a threshold exists exactly when the tier is calibrated")
        if (self.benign_units is None) != (self.false_positive_units is None):
            raise ValueError("unit counts come together")
        return self


class CalibrationResult(BaseModel):
    """A complete measurement, ready to be stored as a candidate."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    calibration_version: CalibrationVersion = CALIBRATION_VERSION
    fusion_version: str
    model_versions: dict[str, JsonValue]
    environment: CalibrationEnvironment
    label_sources: tuple[tuple[LabelSource, str], ...]
    dataset_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
    benign_count: StrictInt
    malicious_count: StrictInt
    targets: CalibrationTargets
    tiers: dict[ResponseTier, TierCalibration]

    @property
    def id(self) -> UUID:
        """Content-addressed: the same measurement is stored once."""
        return calibration_id(self)

    def thresholds(self) -> dict[ResponseTier, float | None]:
        """Each tier's threshold (``None``: the tier may not act on its own)."""
        return {tier: self.tiers[tier].threshold for tier in RESPONSE_TIERS}

    @model_validator(mode="after")
    def _units_match_version(self) -> Self:
        by_unit = self.calibration_version == UNIT_CALIBRATION_VERSION
        if any((tier.benign_units is not None) != by_unit for tier in self.tiers.values()):
            raise ValueError("cp-fpr-v2 tiers carry unit counts; cp-fpr-v1 tiers do not")
        return self


_CALIBRATION_NAMESPACE: Final = UUID("0b6f4d2e-8a13-4c57-9e21-5d7a3c9f1e84")


def calibration_id(result: CalibrationResult) -> UUID:
    """The identity of a measurement: its data, detectors, targets and environment."""
    identity = {
        "calibration_version": result.calibration_version,
        "fusion_version": result.fusion_version,
        "model_versions": result.model_versions,
        "environment": result.environment,
        "dataset_sha256": result.dataset_sha256,
        "targets": result.targets.model_dump(mode="json"),
    }
    digest = hashlib.sha256(canonical_json(identity).encode()).hexdigest()
    return uuid5(_CALIBRATION_NAMESPACE, digest)


def canonical_json(value: object) -> str:
    """Deterministic JSON (sorted keys, no whitespace)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def detector_identity(model_versions: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
    """The detectors a fusion result used, without per-observation data.

    ``anomaly_results.model_versions`` records, per detector, its name, version, registry
    id and (statistics) policy and baseline fingerprints. The baseline fingerprint
    changes with every observation's history, so it is not part of the identity.
    """
    identity: dict[str, JsonValue] = {}
    for name in sorted(model_versions):
        value = model_versions[name]
        if isinstance(value, dict):
            identity[name] = {k: v for k, v in sorted(value.items()) if k != "baseline_fingerprint"}
        else:
            identity[name] = value
    return identity
