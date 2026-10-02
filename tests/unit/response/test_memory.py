"""Immune memory in the baseline policy: visible reason codes, no decision of its own.

Recognition reaches a decision only through ``known_threat``: with the same inputs, a
recognized memory decides exactly what an analyst's known-threat mark decides. A
false-positive history is shown and changes no decision (it never lowers one).
"""

import itertools
from typing import Final

import pytest

from packages.config import AssetCriticalityLevel
from packages.response import (
    BaselinePolicyEngine,
    MemorySignal,
    PolicyInput,
    Recommendation,
    ResponsePolicy,
)
from tests.unit.response.helpers import POLICIES, neighbours

RECOGNIZED: Final = MemorySignal(recognized=True, false_positive_history=False)
FALSE_POSITIVES: Final = MemorySignal(recognized=False, false_positive_history=True)
UNKNOWN: Final = MemorySignal(recognized=False, false_positive_history=False)
MEMORY_CODES: Final = ("IMMUNE_MEMORY_RECOGNIZED", "IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY")
CRITICALITIES: Final[tuple[AssetCriticalityLevel, ...]] = ("low", "medium", "high", "critical")


def scores(policy: ResponsePolicy) -> list[float]:
    thresholds = (
        policy.monitor_score,
        policy.alert_score,
        policy.rate_limit_score,
        policy.block_score,
        policy.isolate_score,
    )
    return sorted({0.0, 1.0, *(value for t in thresholds for value in neighbours(t))})


def grid(policy: ResponsePolicy) -> list[dict[str, object]]:
    confidences = sorted(
        {
            0.0,
            1.0,
            *neighbours(policy.containment_min_confidence),
            *neighbours(policy.block_min_confidence),
            *neighbours(policy.isolate_min_confidence),
        }
    )
    alerts = (0, policy.isolate_min_recent_alerts, policy.repeat_alert_count)
    return [
        {
            "anomaly_score": score,
            "confidence": confidence,
            "asset_criticality": criticality,
            "recent_alert_count": count,
        }
        for score, confidence, criticality, count in itertools.product(
            scores(policy), confidences, CRITICALITIES, alerts
        )
    ]


def decide(policy: ResponsePolicy, values: dict[str, object], **more: object) -> Recommendation:
    return BaselinePolicyEngine(policy).recommend(PolicyInput.model_validate({**values, **more}))


def without_memory_codes(result: Recommendation) -> tuple[str, ...]:
    return tuple(code for code in result.reason_codes if code not in MEMORY_CODES)


@pytest.mark.parametrize("policy", POLICIES, ids=lambda policy: policy.revision)
def test_recognition_decides_exactly_as_a_known_threat(policy: ResponsePolicy) -> None:
    for values in grid(policy):
        marked = decide(policy, values, known_threat=True)
        remembered = decide(policy, values, known_threat=True, memory=RECOGNIZED)
        assert remembered.decision == marked.decision, values
        assert without_memory_codes(remembered) == marked.reason_codes, values
        assert remembered.reason_codes[1] == "IMMUNE_MEMORY_RECOGNIZED"


@pytest.mark.parametrize("policy", POLICIES, ids=lambda policy: policy.revision)
@pytest.mark.parametrize("known", [False, True])
def test_a_false_positive_history_is_shown_and_changes_no_decision(
    policy: ResponsePolicy, known: bool
) -> None:
    for values in grid(policy):
        plain = decide(policy, values, known_threat=known)
        shown = decide(policy, values, known_threat=known, memory=FALSE_POSITIVES)
        assert shown.decision == plain.decision, values
        assert without_memory_codes(shown) == plain.reason_codes, values
        assert shown.reason_codes[1] == "IMMUNE_MEMORY_FALSE_POSITIVE_HISTORY"


@pytest.mark.parametrize("policy", POLICIES, ids=lambda policy: policy.revision)
def test_an_unknown_memory_adds_nothing(policy: ResponsePolicy) -> None:
    for values in grid(policy):
        plain = decide(policy, values, known_threat=False)
        unknown = decide(policy, values, known_threat=False, memory=UNKNOWN)
        assert (unknown.decision, unknown.reason_codes) == (plain.decision, plain.reason_codes)
        assert unknown.inputs.memory == UNKNOWN  # recorded: memory was consulted


def test_the_memory_signal_is_strict() -> None:
    with pytest.raises(ValueError, match="never recognized"):
        MemorySignal(recognized=True, false_positive_history=True)
    for bad in ({"recognized": 1, "false_positive_history": False}, {"recognized": True}):
        with pytest.raises(ValueError, match="validation error"):
            MemorySignal.model_validate(bad)
