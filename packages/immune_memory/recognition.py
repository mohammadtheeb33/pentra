"""Known-threat recognition: what immune memory tells a decision (no I/O).

:func:`recognize` turns a memory (or its absence) into a typed :class:`MemoryContext`, the
advisory context a policy sees (docs/IMMUNE_MEMORY.md §6). ``recognition-v1``: a threat is
*known* exactly when a memory of the **same fingerprint type and version** exists and

1. it has at least ``min_verified`` verified-threat encounters;
2. its false-positive share is below ``max_false_positive_ratio`` (at or above it, with at
   least one false positive, it has a *false-positive history*);
3. it was last seen within ``max_age_days`` of the anomaly being decided.

Otherwise ``recognition`` names the first reason, in this order: ``no_memory``,
``false_positive_history``, ``insufficient_evidence``, ``stale_memory``. Ratios are
compared as exact fractions. The context reports counts and sample sizes next to every
ratio, and no probability: nothing here is a calibrated confidence. A historical best
action is history, never an authorization: nothing in this module can execute, approve
or permit a response.
"""

from datetime import datetime, timedelta
from fractions import Fraction
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from packages.config import ImmuneMemorySettings
from packages.immune_memory.fingerprint import Fingerprint
from packages.immune_memory.memory import (
    BEST_ACTION_RULE,
    CONTAINMENT_ACTIONS,
    OUTCOME_RULE,
    SEVERITY_SCALE,
    ContainmentAction,
    Contribution,
    MemorySnapshot,
)
from packages.response import MemorySignal

RECOGNITION_RULE: Final = "recognition-v1"

Recognition = Literal[
    "recognized",
    "no_memory",
    "false_positive_history",
    "insufficient_evidence",
    "stale_memory",
]
EvidenceStrength = Literal["none", "insufficient", "sufficient"]
MemoryStatus = Literal["found", "not_found", "no_fingerprint", "invalid", "disabled"]
"""``found``/``not_found``: a lookup ran. ``no_fingerprint``: the threat's behavior could
not be fingerprinted. ``invalid``: the stored memory failed validation (it is never used).
``disabled``: ``IMMUNE_MEMORY_ENABLED=false``."""
Source = Literal["cache", "database"]

Count = Annotated[StrictInt, Field(ge=0)]
Ratio = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]


class RecognitionPolicy(BaseModel):
    """The thresholds of ``recognition-v1`` (configuration, recorded with each decision)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    min_verified: Annotated[StrictInt, Field(ge=1)] = 2
    max_false_positive_ratio: Annotated[float, Field(gt=0, le=1, allow_inf_nan=False)] = 0.5
    max_age_days: Annotated[StrictInt, Field(ge=1)] = 365

    @classmethod
    def from_settings(cls, settings: ImmuneMemorySettings) -> Self:
        """The thresholds of the ``IMMUNE_MEMORY_*`` settings."""
        return cls(
            min_verified=settings.immune_memory_known_min_verified,
            max_false_positive_ratio=settings.immune_memory_max_false_positive_ratio,
            max_age_days=settings.immune_memory_recognition_max_age_days,
        )


class ActionHistory(BaseModel):
    """One action's effectiveness samples (verified threats only) and its observed ratio."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    samples: Count
    successes: Count
    success_ratio: Ratio | None


class MemoryContext(BaseModel):
    """The typed memory context of one decision (stored with it, as JSON)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    status: MemoryStatus
    known_threat: StrictBool = False
    recognition: Recognition | None = None
    false_positive_history: StrictBool = False
    fingerprint_type: str | None = None
    fingerprint_version: StrictInt | None = None
    fingerprint: str | None = None
    memory_revision: StrictInt | None = None
    source: Source | None = None
    encounter_count: Count = 0
    verified_threat_count: Count = 0
    false_positive_count: Count = 0
    false_positive_ratio: Ratio | None = None
    response_sample_count: Count = 0
    historical_best_action: ContainmentAction | None = None
    historical_success_ratio: Ratio | None = None
    historical_best_action_samples: Count = 0
    action_history: dict[ContainmentAction, ActionHistory] = Field(default_factory=dict)
    evidence_strength: EvidenceStrength = "none"
    mean_severity_rank: float | None = None
    severity_scale: str = SEVERITY_SCALE
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    own_encounter_excluded: StrictBool = False
    """The deciding threat's own learned encounter was left out (its outcome is not
    evidence about itself, ADIS-P45-003); the counts above are without it."""
    rules: dict[str, str] = Field(
        default_factory=lambda: {
            "recognition": RECOGNITION_RULE,
            "best_action": BEST_ACTION_RULE,
            "outcome": OUTCOME_RULE,
        }
    )
    thresholds: RecognitionPolicy | None = None

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        looked_up = self.status in ("found", "not_found")
        if looked_up != (self.recognition is not None):
            raise ValueError("a recognition is given exactly when a lookup ran")
        if self.known_threat != (self.recognition == "recognized"):
            raise ValueError("known_threat is the recognition verdict")
        if self.known_threat and self.false_positive_history:
            raise ValueError("a false-positive history is never recognized")
        if self.status != "found" and (self.memory_revision is not None or self.encounter_count):
            raise ValueError("only a found memory has a revision and encounters")
        return self

    @classmethod
    def unavailable(cls, status: Literal["no_fingerprint", "invalid", "disabled"]) -> Self:
        """No usable lookup: the decision proceeds without memory, and says so."""
        return cls(status=status)

    def signal(self) -> MemorySignal | None:
        """The policy-input part, or ``None`` when no lookup ran."""
        if self.recognition is None:
            return None
        return MemorySignal(
            recognized=self.known_threat, false_positive_history=self.false_positive_history
        )


def without(memory: MemorySnapshot, contribution: Contribution) -> MemorySnapshot:
    """``memory`` as if one current encounter (``contribution``) had never been learned.

    The revision and seen interval stay those of the stored memory; the best action is
    recomputed from the remaining evidence.

    Raises:
        pydantic.ValidationError: ``contribution`` is not part of ``memory``.
    """
    aggregate = memory.aggregate.replace(contribution, None)
    return MemorySnapshot(
        memory_id=memory.memory_id,
        fingerprint=memory.fingerprint,
        revision=memory.revision,
        first_seen=memory.first_seen,
        last_seen=memory.last_seen,
        aggregate=aggregate,
        best_action=aggregate.best_action,
    )


def _ratio(value: Fraction | None) -> float | None:
    return None if value is None else float(value)


def recognize(
    memory: MemorySnapshot | None,
    fingerprint: Fingerprint,
    *,
    policy: RecognitionPolicy,
    as_of: datetime,
    source: Source,
    own_encounter_excluded: bool = False,
) -> MemoryContext:
    """``recognition-v1`` over the memory of ``fingerprint`` (``None``: no memory).

    ``own_encounter_excluded`` records that ``memory`` was passed through :func:`without`
    for the deciding threat.

    Raises:
        ValueError: ``memory`` belongs to another fingerprint, type or version: versions
            are never matched across.
    """
    if memory is None:
        return MemoryContext(
            status="not_found",
            recognition="no_memory",
            fingerprint_type=fingerprint.fingerprint_type,
            fingerprint_version=fingerprint.fingerprint_version,
            fingerprint=fingerprint.value,
            source=source,
            thresholds=policy,
        )
    if memory.fingerprint != fingerprint:
        raise ValueError("the memory belongs to another fingerprint, type or version")
    aggregate = memory.aggregate
    fp_ratio = aggregate.false_positive_ratio
    threshold = Fraction(str(policy.max_false_positive_ratio))
    false_positive_history = (
        aggregate.false_positive_count > 0 and fp_ratio is not None and fp_ratio >= threshold
    )
    verified = aggregate.verified_threat_count
    recognition: Recognition
    if aggregate.encounter_count == 0:
        recognition = "no_memory"
    elif false_positive_history:
        recognition = "false_positive_history"
    elif verified < policy.min_verified:
        recognition = "insufficient_evidence"
    elif memory.last_seen < as_of - timedelta(days=policy.max_age_days):
        recognition = "stale_memory"
    else:
        recognition = "recognized"
    if verified == 0:
        strength: EvidenceStrength = "none"
    elif verified < policy.min_verified:
        strength = "insufficient"
    else:
        strength = "sufficient"
    best = memory.best_action
    best_stats = None if best is None else aggregate.actions[best]
    return MemoryContext(
        status="found",
        known_threat=recognition == "recognized",
        recognition=recognition,
        false_positive_history=false_positive_history,
        memory_revision=memory.revision,
        encounter_count=aggregate.encounter_count,
        verified_threat_count=verified,
        false_positive_count=aggregate.false_positive_count,
        false_positive_ratio=_ratio(fp_ratio),
        response_sample_count=aggregate.response_sample_count,
        own_encounter_excluded=own_encounter_excluded,
        historical_best_action=best,
        historical_success_ratio=None if best_stats is None else _ratio(best_stats.ratio),
        historical_best_action_samples=0 if best_stats is None else best_stats.samples,
        action_history={
            action: ActionHistory(
                samples=aggregate.actions[action].samples,
                successes=aggregate.actions[action].successes,
                success_ratio=_ratio(aggregate.actions[action].ratio),
            )
            for action in CONTAINMENT_ACTIONS
            if aggregate.actions[action].samples
        },
        evidence_strength=strength,
        mean_severity_rank=_ratio(aggregate.mean_severity_rank),
        first_seen=memory.first_seen,
        last_seen=memory.last_seen,
        fingerprint_type=fingerprint.fingerprint_type,
        fingerprint_version=fingerprint.fingerprint_version,
        fingerprint=fingerprint.value,
        source=source,
        thresholds=policy,
    )
