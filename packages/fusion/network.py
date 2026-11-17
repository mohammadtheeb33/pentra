"""Fusion ``weighted-mean-v6``: per-network decisions, modes and response eligibility.

docs/PHASE2_DEVELOPMENT_PLAN.md Step 2.11. A network decides with its own detector bundle
(models, novelty baseline, joint calibration) in one of three modes, and every result
keeps two scores side by side:

* **full**: ``max(S', danger, novelty, surge)`` with ``S' = max(0, S - shift)``;
* **model-free**: ``max(stat', danger, surge)``, the detectors that need no trained model
  (the self-calibrating statistics and the fixed danger rules).

``enforcing`` publishes the full score; ``shadow`` and ``learning`` publish the model-free
one and keep the full level as evidence. Enforcing without a calibrated bundle, or under
``critical_gate = required`` before the critical gate passed, decides as shadow.

An **incomplete** vector (the rolling state overflowed, Step 2.10) has lower-bound
features: every model and the statistics abstain (a lower bound can look like a drop),
the danger rules (``>=`` thresholds) still apply, and **surge** evidence from the exact
ingest counters against the baseline's clean distribution of ``connection_count_1m`` is
added, capped below ``surge_max_level``'s successor: it says the host is unusually busy,
never that it is attacked.

The published severity is never lowered to restrict an action: eligibility for an
automated response is a separate field with explicit reasons, read by Phase 4 as one more
blocker. Every rule here is a pure function shared by the engine and the result
validator, so a stored decision can always be recomputed and checked.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Final, Literal, Self
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    model_serializer,
    model_validator,
)

from packages.fusion.corroboration import Window, WindowEvidence
from packages.fusion.danger import DangerAssessment
from packages.fusion.incidents import DANGER_CLASSES
from packages.fusion.levels import DETECTION_LEVELS, DetectionLevel, LevelThresholds
from packages.fusion.novelty import NoveltyBaseline, NoveltyPolicy, novelty_score

Score = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
Mode = Literal["learning", "shadow", "enforcing"]
Eligibility = Literal["eligible", "restricted"]
RestrictionReason = Literal[
    "NOT_ENFORCING",
    "FEATURE_STATE_INCOMPLETE",
    "CRITICAL_CALIBRATION_UNVERIFIED",
    "DEGRADED_SURGE",
]
ModeReason = Literal[
    "NO_BUNDLE", "BUNDLE_UNCALIBRATED", "CRITICAL_GATE_REQUIRED", "SCOPE_DEFINITION_CHANGED"
]
SURGE_FEATURE: Final = "connection_count_1m"
"""The clean distribution the ingest counters' connections are compared with."""
SURGE_MARGIN: Final = 0.01
"""Surge stays this far below the start of the level after its ceiling."""


class NetworkPolicy(BaseModel):
    """The network part of the ``v6`` policy (part of the fusion version)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    critical_gate: Literal["staged", "required"] = "staged"
    surge_max_level: Literal["low", "medium"] = "low"


class OperatingPoint(BaseModel):
    """A joint calibration's chosen point (``fusion_calibration`` bundle member).

    ``scale`` is the grid parameter in [0, 1]: novelty thresholds are multiplied by
    ``1 + scale * (novelty_scale_max - 1)`` and ``S`` is lowered by
    ``scale * anomaly_shift_max``. ``demoted_rules`` are danger rules whose clean firing
    exceeded the budget on this network: they keep their evidence, not their level floor.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    scale: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)]
    novelty_scale_max: Annotated[float, Field(ge=1, le=100, allow_inf_nan=False)] = 4.0
    anomaly_shift_max: Annotated[float, Field(ge=0, le=0.5, allow_inf_nan=False)] = 0.3
    known_margin_max: Annotated[float, Field(ge=0, le=1, allow_inf_nan=False)] = 0.5
    """At ``scale`` 1 the known-threat threshold moves this share of the way to 1."""
    demoted_rules: Annotated[tuple[str, ...], Field(max_length=32)] = ()

    @property
    def novelty_factor(self) -> float:
        """Multiplier of the novelty thresholds (1: the baseline's own)."""
        return 1 + self.scale * (self.novelty_scale_max - 1)

    @property
    def anomaly_shift(self) -> float:
        """How much ``S`` is lowered before it competes for the final score."""
        return self.scale * self.anomaly_shift_max


@dataclass(frozen=True, slots=True)
class KnownInput:
    """The bundle's known-threat model's view of one vector (Step 2.13)."""

    probability: float
    threshold: float
    eligible: bool
    model_name: str
    model_version: str
    registry_version_id: UUID


@dataclass(frozen=True, slots=True)
class DecisionContext:
    """What fusion knows about the network when it decides (not part of the evidence).

    A plain dataclass: it is built for every vector and holds the loaded baseline, which a
    validating model would re-check in full each time (about 3 ms per vector).
    """

    network_id: UUID | None
    requested_mode: Mode
    bundle_id: UUID | None = None
    calibration_id: UUID | None = None
    operating_point: OperatingPoint | None = None
    critical_verified: bool = False
    state_complete: bool = True
    ingest: dict[str, int] | None = None
    novelty_baseline: NoveltyBaseline | None = None
    known: KnownInput | None = None
    previous: tuple[Window, ...] = ()
    """``weighted-mean-v7``: the entity's earlier windows of the last day, oldest first."""
    suppressed: Mapping[str, UUID] | None = None
    """``weighted-mean-v7``: evidence classes muted for this entity and window by detection
    context entries, each with the entry muting it (packages/fusion/context.py)."""
    scope_changed: bool = False
    """The bundle's role models were trained for other ranges or roles than the network
    has now (Step 2.21-a): the decision never enforces (``SCOPE_DEFINITION_CHANGED``)."""


class NetworkDecision(BaseModel):
    """The stored ``v6`` decision: both paths, the mode, the published severity and why."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    network_id: UUID | None
    requested_mode: Mode
    mode: Mode
    mode_reasons: Annotated[tuple[ModeReason, ...], Field(max_length=3)]
    bundle_id: UUID | None
    calibration_id: UUID | None
    operating_point: OperatingPoint | None
    novelty_baseline_sha256: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")] | None
    state_complete: bool
    ingest: dict[str, int] | None
    critical_verified: bool
    shifted_anomaly: Score
    surge_score: Score | None
    full_score: Score
    full_level: DetectionLevel
    model_free_score: Score
    model_free_level: DetectionLevel
    detected_severity: DetectionLevel
    automated_response_eligibility: Eligibility
    eligibility_reasons: Annotated[tuple[RestrictionReason, ...], Field(max_length=4)]
    critical_calibration_status: Literal["verified", "unverified"]
    scope_changed: bool = False
    """See :attr:`DecisionContext.scope_changed`; not serialized when false, so every
    earlier decision payload is unchanged."""

    @model_serializer(mode="wrap")
    def _without_default_scope(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if not data.get("scope_changed", False):
            data.pop("scope_changed", None)
        return data

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.automated_response_eligibility == "eligible") != (not self.eligibility_reasons):
            raise ValueError("eligible exactly when nothing restricts the response")
        if self.critical_calibration_status != (
            "verified" if self.critical_verified else "unverified"
        ):
            raise ValueError("critical calibration status disagrees with the gate")
        if (self.ingest is None) != self.state_complete:
            raise ValueError("ingest counters accompany exactly the incomplete vectors")
        return self


def effective_mode(
    policy: NetworkPolicy, context: DecisionContext
) -> tuple[Mode, tuple[ModeReason, ...]]:
    """The mode the decision uses, and why it differs from the requested one."""
    mode: Mode = context.requested_mode
    reasons: list[ModeReason] = []
    if mode != "learning" and context.bundle_id is None:
        return "learning", ("NO_BUNDLE",)
    if mode == "enforcing" and context.scope_changed:
        mode, reasons = "shadow", ["SCOPE_DEFINITION_CHANGED"]
    elif mode == "enforcing" and context.operating_point is None:
        mode, reasons = "shadow", ["BUNDLE_UNCALIBRATED"]
    elif (
        mode == "enforcing" and policy.critical_gate == "required" and not context.critical_verified
    ):
        mode, reasons = "shadow", ["CRITICAL_GATE_REQUIRED"]
    return mode, tuple(reasons)


def scaled_novelty_policy(
    baseline: NoveltyBaseline,
    point: OperatingPoint | None,
    *,
    medium: float,
    high: float,
    critical: float,
) -> NoveltyPolicy:
    """The baseline's novelty policy with thresholds scaled by the operating point."""
    factor = 1.0 if point is None else point.novelty_factor
    base = NoveltyPolicy.of(baseline, medium=medium, high=high, critical=critical)
    return base.model_copy(
        update={"thresholds": tuple(threshold * factor for threshold in base.thresholds)}
    )


def surge_score(
    policy: NetworkPolicy,
    novelty: NoveltyPolicy,
    baseline: NoveltyBaseline,
    ingest: Mapping[str, int],
    base: LevelThresholds,
) -> float:
    """Ingest activity against the clean baseline, capped below the next level's start."""
    if SURGE_FEATURE not in baseline.features:
        return 0.0
    evidence = baseline.feature_evidence(SURGE_FEATURE, float(ingest.get("connections", 0)))
    following = base.medium if policy.surge_max_level == "low" else base.high
    return min(novelty_score(novelty, evidence), following - SURGE_MARGIN)


def floored_level(
    thresholds: LevelThresholds,
    base: LevelThresholds,
    score: float,
    floors: tuple[float, ...],
) -> DetectionLevel:
    """The score's level under the host's thresholds, at least each floor's base level."""
    levels = [thresholds.level(score), *(base.level(floor) for floor in floors)]
    return max(levels, key=DETECTION_LEVELS.index)


def restrictions(
    mode: Mode,
    *,
    state_complete: bool,
    severity: DetectionLevel,
    critical_verified: bool,
    surge_only: bool,
) -> tuple[RestrictionReason, ...]:
    """Why an automated response may not act on this decision (empty: it may)."""
    reasons: list[RestrictionReason] = []
    if mode != "enforcing":
        reasons.append("NOT_ENFORCING")
    if not state_complete:
        reasons.append("FEATURE_STATE_INCOMPLETE")
    if severity == "critical" and not critical_verified:
        reasons.append("CRITICAL_CALIBRATION_UNVERIFIED")
    if surge_only:
        reasons.append("DEGRADED_SURGE")
    return tuple(reasons)


def window_evidence(
    base: LevelThresholds,
    danger: DangerAssessment,
    *,
    enforcing: bool,
    shifted_anomaly: float,
    statistics_shifted: float,
    novelty: float,
    known: float,
    surge: float,
) -> WindowEvidence:
    """The evidence classes of one window, as ``weighted-mean-v7`` corroborates them.

    The classes of the published path only: enforcing, the shifted mean ``S'`` (class
    ``anomaly``), novelty and known-threat evidence; otherwise the shifted statistics. Each
    fired danger rule is its behavior class (``scan_sweep``...), surge is ``surge``. A
    class's level is its score's base level and its strength the score; the strongest score
    of a class wins. Classes below ``low`` are left out.
    """
    scores: dict[str, float] = {}

    def offer(name: str, score: float) -> None:
        if score > 0 and DETECTION_LEVELS.index(base.level(score)) >= 1:
            scores[name] = max(scores.get(name, 0.0), score)

    offer("anomaly", shifted_anomaly if enforcing else statistics_shifted)
    for signal in danger.signals:
        offer(DANGER_CLASSES.get(signal.signal, "anomaly_other"), signal.score)
    if enforcing:
        offer("novelty", novelty)
        offer("known_threat", known)
    offer("surge", surge)
    return WindowEvidence(
        levels={name: base.level(score) for name, score in sorted(scores.items())},
        strengths=dict(sorted(scores.items())),
    )


def validated_levels(
    base: LevelThresholds, danger: DangerAssessment, point: OperatingPoint | None
) -> tuple[bool, bool]:
    """Whether a danger rule the network's calibration kept reached high, and critical.

    Without a calibration no rule is validated on this network. ``danger`` holds only the
    rules the calibration kept (the demoted ones are left out before assessing).
    """
    if point is None:
        return False, False
    # An evidence-only rule (Step 2.21-c) validates nothing until it raises a level.
    levels = {base.level(signal.score) for signal in danger.signals if signal.floor}
    return bool(levels & {"high", "critical"}), "critical" in levels
