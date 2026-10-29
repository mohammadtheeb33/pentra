"""Danger escalation (pentra.pdf, Danger Theory): explicit attack patterns over host features.

The anomaly score ``S = 0.4·IF + 0.4·AE + 0.2·Stat`` measures how *unusual* a host is.
It misses blatant attacks when the models' training data was unusual too, and it says
nothing when the anomaly models are out of their domain. Danger rules measure how
*dangerous* the host's recent activity is, independent of any trained model: a scan of
hundreds of ports with nearly empty connections, a burst of failed logins, gigabytes
sent outside. Fusion ``weighted-mean-v4`` takes ``max(S, danger)``, so danger can raise
a level but never lower one.

Pure and deterministic: the score depends only on the vector and the policy.
"""

import math
from collections.abc import Mapping
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from packages.config import DangerRuleSettings, DangerSignal
from packages.features import feature_names

Score = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
_KNOWN = frozenset(feature_names("3.0"))  # a superset of every earlier feature set
_CONNECTIONS = "connection_count_5m"
_BYTES = ("bytes_sent_5m", "bytes_received_5m")


class DangerPolicy(BaseModel):
    """The rules and the level starts their values map to (part of the fusion version)."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    rules: Annotated[tuple[DangerRuleSettings, ...], Field(max_length=32)]
    medium: Score
    high: Score
    critical: Score

    @model_validator(mode="after")
    def _valid(self) -> Self:
        unknown = sorted({rule.feature for rule in self.rules} - _KNOWN)
        if unknown:
            raise ValueError(f"danger rules name unknown features: {', '.join(unknown)}")
        if not 0 < self.medium < self.high < self.critical < 1:
            raise ValueError("danger level starts must increase within (0, 1)")
        return self


class DangerEvidence(BaseModel):
    """One rule that fired: its signal, feature, observed value and score."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    signal: DangerSignal
    feature: str
    value: Annotated[float, Field(ge=0, allow_inf_nan=False)]
    score: Score


class DangerAssessment(BaseModel):
    """The danger score (the highest rule score, 0 when none fired) and its evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")
    score: Score
    signals: Annotated[tuple[DangerEvidence, ...], Field(max_length=32)]

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.score != max((item.score for item in self.signals), default=0.0):
            raise ValueError("danger score must be the highest signal score")
        return self


def rule_score(rule: DangerRuleSettings, value: float, policy: DangerPolicy) -> float:
    """Piecewise-linear map of ``value`` onto the level starts (0 below ``medium``)."""
    if value < rule.medium:
        return 0.0
    if value < rule.high:
        fraction = (value - rule.medium) / (rule.high - rule.medium)
        return policy.medium + fraction * (policy.high - policy.medium)
    if value < rule.critical:
        fraction = (value - rule.high) / (rule.critical - rule.high)
        return policy.high + fraction * (policy.critical - policy.high)
    # Above critical: approach 1 without reaching it, so stronger evidence still ranks higher.
    return policy.critical + (1 - policy.critical) * 0.9 * (1 - rule.critical / value)


def assess(policy: DangerPolicy, values: Mapping[str, int | float]) -> DangerAssessment:
    """Evaluate every applicable rule on a vector's named feature ``values``.

    Rules on features the vector's feature set lacks are skipped.
    """
    connections = float(values.get(_CONNECTIONS, 0))
    traffic = math.fsum(float(values.get(name, 0)) for name in _BYTES)
    mean_bytes = traffic / connections if connections > 0 else math.inf
    fired: list[DangerEvidence] = []
    for rule in policy.rules:
        if rule.feature not in values:
            continue
        if (
            rule.max_mean_connection_bytes is not None
            and mean_bytes > rule.max_mean_connection_bytes
        ):
            continue
        value = float(values[rule.feature])
        score = rule_score(rule, value, policy)
        if score > 0:
            fired.append(
                DangerEvidence(signal=rule.signal, feature=rule.feature, value=value, score=score)
            )
    fired.sort(key=lambda item: (-item.score, item.signal))
    return DangerAssessment(
        score=max((item.score for item in fired), default=0.0), signals=tuple(fired)
    )
