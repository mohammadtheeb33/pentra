"""The baseline policy's thresholds as an immutable, content-addressed snapshot."""

import hashlib
import json
from itertools import pairwise
from typing import Annotated, Final, Literal, Self

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, model_validator

from packages.config import AssetCriticalityLevel, ResponsePolicySettings
from packages.fusion.levels import LevelThresholds
from packages.response.contracts import MAX_RECENT_ALERTS

BASELINE_ALGORITHM: Final = "baseline-rules-v1"
LEVEL_ALGORITHM: Final = "baseline-rules-v2"
"""Starts from the anomaly's detection level: one action per level (pentra.pdf §3 step 4)."""

BaselineAlgorithm = Literal["baseline-rules-v1", "baseline-rules-v2"]

Threshold = Annotated[float, Field(strict=True, gt=0, le=1, allow_inf_nan=False)]
Confidence = Annotated[float, Field(strict=True, ge=0, le=1, allow_inf_nan=False)]
AlertCount = Annotated[StrictInt, Field(ge=1, le=MAX_RECENT_ALERTS)]


class ResponsePolicy(BaseModel):
    """Every value the baseline rules read; any change changes :attr:`version`.

    ``baseline-rules-v1`` starts from the score thresholds (band starts, inclusive), which
    strictly increase: ``monitor < alert < rate_limit < block < isolate``.
    ``baseline-rules-v2`` starts from the anomaly's detection level instead (``none`` ->
    no action, ``low`` -> monitor, ``medium`` -> rate limit, ``high`` -> block,
    ``critical`` -> isolate); ``levels`` are the base level starts it uses for an input
    without a level. Confidence gates do not decrease: ``containment <= block <= isolate``.

    The model's default stays v1 so snapshots and research code built without settings
    keep their recorded behavior; services take ``RESPONSE_POLICY_ALGORITHM`` (default v2).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")
    algorithm: BaselineAlgorithm = BASELINE_ALGORITHM
    revision: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")] = "v1"
    monitor_score: Threshold = 0.3
    alert_score: Threshold = 0.5
    rate_limit_score: Threshold = 0.7
    block_score: Threshold = 0.8
    isolate_score: Threshold = 0.9
    containment_min_confidence: Confidence = 0.5
    block_min_confidence: Confidence = 0.7
    isolate_min_confidence: Confidence = 0.85
    repeat_alert_count: AlertCount = 3
    isolate_min_recent_alerts: AlertCount = 5
    escalate_min_criticality: AssetCriticalityLevel = "high"
    isolate_max_criticality: AssetCriticalityLevel = "high"
    honeypot_enabled: StrictBool = False
    honeypot_max_criticality: AssetCriticalityLevel = "low"
    honeypot_min_confidence: Confidence = 0.7
    levels: LevelThresholds | None = None

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if (self.levels is not None) != (self.algorithm == LEVEL_ALGORITHM):
            raise ValueError("exactly baseline-rules-v2 carries level starts")
        scores = (
            self.monitor_score,
            self.alert_score,
            self.rate_limit_score,
            self.block_score,
            self.isolate_score,
        )
        if any(lower >= upper for lower, upper in pairwise(scores)):
            raise ValueError("score thresholds must strictly increase")
        confidences = (
            self.containment_min_confidence,
            self.block_min_confidence,
            self.isolate_min_confidence,
        )
        if any(lower > upper for lower, upper in pairwise(confidences)):
            raise ValueError("confidence gates must not decrease")
        return self

    @property
    def version(self) -> str:
        """Operator revision plus the SHA-256 of every behavioral value.

        A v1 policy hashes exactly as before levels existed, so stored versions still match.
        """
        dumped = self.model_dump(mode="json", exclude={"levels"} if self.levels is None else None)
        digest = hashlib.sha256(
            json.dumps(dumped, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return f"{self.revision}:{digest}"

    @classmethod
    def from_settings(cls, settings: ResponsePolicySettings) -> Self:
        """Copy the validated ``RESPONSE_POLICY_*`` settings into a policy snapshot."""
        levelled = settings.response_policy_algorithm == LEVEL_ALGORITHM
        return cls(
            algorithm=settings.response_policy_algorithm,
            levels=LevelThresholds(
                low=settings.detection_level_low,
                medium=settings.detection_level_medium,
                high=settings.detection_level_high,
                critical=settings.detection_level_critical,
            )
            if levelled
            else None,
            revision=settings.response_policy_revision,
            monitor_score=settings.response_policy_monitor_score,
            alert_score=settings.response_policy_alert_score,
            rate_limit_score=settings.response_policy_rate_limit_score,
            block_score=settings.response_policy_block_score,
            isolate_score=settings.response_policy_isolate_score,
            containment_min_confidence=settings.response_policy_containment_min_confidence,
            block_min_confidence=settings.response_policy_block_min_confidence,
            isolate_min_confidence=settings.response_policy_isolate_min_confidence,
            repeat_alert_count=settings.response_policy_repeat_alert_count,
            isolate_min_recent_alerts=settings.response_policy_isolate_min_recent_alerts,
            escalate_min_criticality=settings.response_policy_escalate_min_criticality,
            isolate_max_criticality=settings.response_policy_isolate_max_criticality,
            honeypot_enabled=settings.response_policy_honeypot_enabled,
            honeypot_max_criticality=settings.response_policy_honeypot_max_criticality,
            honeypot_min_confidence=settings.response_policy_honeypot_min_confidence,
        )
