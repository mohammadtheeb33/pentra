"""Corroboration and accumulated risk of an entity's evidence (Step 2.21-d).

Two pure rules over an entity's recent decisions, for the per-entity fusion of Step 2.21.
Neither keeps state of its own: both read the entity's stored results of the last day,
so a replay, a batch and a sequential run decide the same.

**Corroboration (fewer false alarms).** One window that reaches ``medium`` on a single
kind of evidence is usually a benign oddity. A window's level stands only when the
evidence is corroborated:

* two different evidence classes reach ``medium`` in the window; or
* the same class reached ``medium`` in at least ``k`` of the entity's last ``n`` windows
  (this one included); or
* a danger rule validated on this network (its calibration kept its level floor) reaches
  ``high``.

Otherwise the published level is ``low`` (watched, not alerted) with the reason
``UNCORROBORATED``. A ``critical`` level from a validated rule is never lowered.

**Accumulated risk (slow and quiet attacks).** Evidence too weak to alert on its own still
counts when it keeps coming. The entity's risk at time ``t`` is::

    risk(t) = sum over its windows w of the last day of 2 ** (-(t - t_w) / half_life) * c_w

over the windows since the entity's latest alerted one (evidence that already alerted
belongs to its incident). ``c_w`` sums, over the evidence classes of window ``w`` at
``low`` or above, the class weight times the evidence strength (one contribution per class
per window). Each class contributes at most ``class_cap`` over the day, counted from the
newest window back, so steady benign noise of one kind cannot build risk without limit
while evidence that keeps coming stays present. Risk at or above a level's threshold raises the
decision to that level with the reason ``RISK_ACCUMULATED``.
"""

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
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

from packages.fusion.levels import DETECTION_LEVELS, DetectionLevel

RISK_HORIZON: Final = timedelta(days=1)
"""How far back the entity's windows are read."""
Strength = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
EvidenceReason = Literal["UNCORROBORATED", "RISK_ACCUMULATED"]


def rank(level: DetectionLevel) -> int:
    """The position of ``level`` in :data:`DETECTION_LEVELS` (``none`` is 0)."""
    return DETECTION_LEVELS.index(level)


@dataclass(frozen=True, slots=True)
class Window:
    """One decided window of an entity: when, and each evidence class's level and strength.

    ``strength`` is the class's score in [0, 1] (the detector or rule score behind it).
    """

    at: datetime
    levels: Mapping[str, DetectionLevel]
    strengths: Mapping[str, float] = field(default_factory=dict)
    alerted: bool = False
    """The window's published level was ``medium`` or higher: it opened or fed an incident."""


@dataclass(frozen=True, slots=True)
class CorroborationPolicy:
    """The parameters (part of the fusion version; calibrated per network)."""

    k: int = 3
    n: int = 5
    half_life: timedelta = timedelta(hours=6)
    class_cap: float = 2.0
    class_weights: Mapping[str, float] = field(default_factory=dict)
    """Weight per evidence class; a class absent here weighs 1."""
    risk_medium: float = 3.0
    risk_high: float = 6.0

    def __post_init__(self) -> None:
        if not 1 <= self.k <= self.n:
            raise ValueError("corroboration needs 1 <= k <= n")
        if self.half_life <= timedelta(0) or self.class_cap <= 0:
            raise ValueError("half life and class cap must be positive")
        if not 0 < self.risk_medium < self.risk_high:
            raise ValueError("risk thresholds must satisfy 0 < medium < high")


@dataclass(frozen=True, slots=True)
class Decision:
    """The published level of a window and why it differs from the window's own level."""

    level: DetectionLevel
    window_level: DetectionLevel
    risk: float
    reasons: tuple[EvidenceReason, ...]


def corroborated(
    current: Window,
    previous: Sequence[Window],
    policy: CorroborationPolicy,
    *,
    validated_high: bool,
) -> bool:
    """Whether the current window's ``medium`` or higher evidence is corroborated.

    ``previous`` are the entity's earlier windows, oldest first; only the last ``n - 1``
    count. ``validated_high`` says a danger rule validated on this network reached
    ``high`` in this window.
    """
    if validated_high:
        return True
    alerting = {name for name, level in current.levels.items() if rank(level) >= rank("medium")}
    if len(alerting) >= 2:
        return True
    recent = [*previous[-(policy.n - 1) :], current] if policy.n > 1 else [current]
    for name in alerting:
        hits = sum(rank(window.levels.get(name, "none")) >= rank("medium") for window in recent)
        if hits >= policy.k:
            return True
    return False


def risk(at: datetime, windows: Sequence[Window], policy: CorroborationPolicy) -> float:
    """The entity's accumulated risk at ``at`` over its windows of the last day.

    Only evidence since the entity's latest alerted window counts: what already alerted
    belongs to its incident, so it never raises the windows after it again.
    """
    totals: dict[str, float] = {}
    value = 0.0
    alerted = [window.at for window in windows if window.alerted and window.at <= at]
    since = max(alerted) if alerted else None
    for window in sorted(windows, key=lambda item: item.at, reverse=True):  # newest first
        age = at - window.at
        if age < timedelta(0) or age > RISK_HORIZON or (since is not None and window.at <= since):
            continue
        decay = math.pow(2.0, -age / policy.half_life)
        for name, level in window.levels.items():
            if rank(level) < rank("low"):
                continue
            weight = policy.class_weights.get(name, 1.0)
            strength = min(1.0, max(0.0, window.strengths.get(name, 1.0)))
            room = policy.class_cap - totals.get(name, 0.0)
            contribution = min(weight * strength, max(0.0, room))
            if contribution <= 0:
                continue
            totals[name] = totals.get(name, 0.0) + contribution
            value += decay * contribution
    return value


def prior_hits(
    current: Window, previous: Sequence[Window], policy: CorroborationPolicy
) -> dict[str, int]:
    """For each class alerting in ``current``, its ``medium``+ windows among the last ``n - 1``."""
    alerting = sorted(
        name for name, level in current.levels.items() if rank(level) >= rank("medium")
    )
    recent = previous[-(policy.n - 1) :] if policy.n > 1 else []
    return {
        name: sum(rank(window.levels.get(name, "none")) >= rank("medium") for window in recent)
        for name in alerting
    }


def resolve(
    window_level: DetectionLevel,
    current_levels: Mapping[str, DetectionLevel],
    hits: Mapping[str, int],
    accumulated: float,
    policy: CorroborationPolicy,
    *,
    validated_high: bool,
    validated_critical: bool,
) -> tuple[DetectionLevel, tuple[EvidenceReason, ...]]:
    """The published level from the window's level and its stored corroboration evidence.

    The arithmetic the engine and the result validator share: ``hits`` are
    :func:`prior_hits`, ``accumulated`` is :func:`risk` (the current window included).
    """
    reasons: list[EvidenceReason] = []
    level = window_level
    alerting = [name for name, value in current_levels.items() if rank(value) >= rank("medium")]
    supported = (
        validated_high
        or len(alerting) >= 2
        or any(hits.get(name, 0) + 1 >= policy.k for name in alerting)
    )
    if rank(level) >= rank("medium") and not validated_critical and not supported:
        level = "low"
        reasons.append("UNCORROBORATED")
    raised: DetectionLevel | None = None
    if accumulated >= policy.risk_high:
        raised = "high"
    elif accumulated >= policy.risk_medium:
        raised = "medium"
    if raised is not None and rank(raised) > rank(level):
        level = raised
        reasons.append("RISK_ACCUMULATED")
    return level, tuple(reasons)


def decide(
    current: Window,
    window_level: DetectionLevel,
    previous: Sequence[Window],
    policy: CorroborationPolicy,
    *,
    validated_high: bool = False,
    validated_critical: bool = False,
) -> Decision:
    """Corroborate the window's level, then raise it by the accumulated risk."""
    accumulated = round(risk(current.at, [*previous, current], policy), 6)
    level, reasons = resolve(
        window_level,
        current.levels,
        prior_hits(current, previous, policy),
        accumulated,
        policy,
        validated_high=validated_high,
        validated_critical=validated_critical,
    )
    return Decision(level, window_level, accumulated, reasons)


class CorroborationSettings(BaseModel):
    """The ``weighted-mean-v7`` corroboration parameters (part of the fusion version).

    The risk thresholds are those at operating-point scale 0; a network's calibration
    multiplies them by ``1 + scale * (risk_scale_max - 1)``, so a stricter point needs more
    accumulated evidence.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    k: Annotated[int, Field(ge=1, le=64)] = 3
    n: Annotated[int, Field(ge=1, le=64)] = 5
    half_life_hours: Annotated[float, Field(gt=0, le=24, allow_inf_nan=False)] = 6.0
    class_cap: Annotated[float, Field(gt=0, le=100, allow_inf_nan=False)] = 2.0
    risk_medium: Annotated[float, Field(gt=0, le=1_000, allow_inf_nan=False)] = 3.0
    risk_high: Annotated[float, Field(gt=0, le=1_000, allow_inf_nan=False)] = 6.0
    risk_scale_max: Annotated[float, Field(ge=1, le=100, allow_inf_nan=False)] = 3.0
    history_limit: Annotated[int, Field(ge=1, le=2_048)] = 512
    """Earlier windows of the entity read per decision (newest first, within a day)."""

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.k > self.n:
            raise ValueError("corroboration needs k <= n")
        if self.risk_medium >= self.risk_high:
            raise ValueError("risk thresholds must satisfy medium < high")
        return self

    def policy(self, scale: float = 0.0) -> CorroborationPolicy:
        """The pure policy at an operating point's ``scale`` (0 without a calibration)."""
        factor = 1 + scale * (self.risk_scale_max - 1)
        return CorroborationPolicy(
            k=self.k,
            n=self.n,
            half_life=timedelta(hours=self.half_life_hours),
            class_cap=self.class_cap,
            risk_medium=self.risk_medium * factor,
            risk_high=self.risk_high * factor,
        )


class WindowEvidence(BaseModel):
    """One window's evidence classes: level and strength of each (stored with the result)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    levels: Annotated[dict[str, DetectionLevel], Field(max_length=32)]
    strengths: Annotated[dict[str, Strength], Field(max_length=32)]

    @model_validator(mode="after")
    def _paired(self) -> Self:
        if set(self.levels) != set(self.strengths):
            raise ValueError("every evidence class needs a level and a strength")
        return self

    def window(self, at: datetime, *, alerted: bool = False) -> Window:
        """The pure window at ``at``; ``alerted`` when its published level was medium or more."""
        return Window(at, dict(self.levels), dict(self.strengths), alerted)


class SuppressedEvidence(BaseModel):
    """A danger rule that fired but whose class a context entry muted (Step 2.21-e)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    signal: str
    feature: str
    value: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    score: Strength
    evidence_class: str
    entry_id: UUID


class CorroborationEvidence(BaseModel):
    """How ``weighted-mean-v7`` turned the window's level into the published one."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    current: WindowEvidence
    window_level: DetectionLevel
    prior_hits: Annotated[dict[str, Annotated[int, Field(ge=0, le=64)]], Field(max_length=32)]
    risk: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    previous_windows: Annotated[int, Field(ge=0, le=2_048)]
    validated_high: bool
    validated_critical: bool
    level: DetectionLevel
    reasons: Annotated[tuple[EvidenceReason, ...], Field(max_length=2)]
    suppressed: Annotated[tuple[SuppressedEvidence, ...], Field(max_length=32)] = ()
    """Evidence muted by detection context entries; not part of the level or the risk."""

    @model_serializer(mode="wrap")
    def _without_empty_suppressed(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if not data.get("suppressed"):
            data.pop("suppressed", None)  # results without muted evidence serialize as before
        return data

    def check(self, settings: CorroborationSettings, scale: float) -> None:
        """Recompute the published level from the stored evidence.

        Raises:
            ValueError: The evidence does not give the stored level and reasons.
        """
        level, reasons = resolve(
            self.window_level,
            self.current.levels,
            self.prior_hits,
            self.risk,
            settings.policy(scale),
            validated_high=self.validated_high,
            validated_critical=self.validated_critical,
        )
        if (level, reasons) != (self.level, self.reasons):
            raise ValueError("corroboration evidence disagrees with its published level")
