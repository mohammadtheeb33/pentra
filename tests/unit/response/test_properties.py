"""Invariants over exhaustive boundary grids and random policies, stated independently.

Each invariant restates a rule from the policy definition directly from the inputs and
thresholds, so an engine bug and a test bug would have to coincide to go unnoticed.
"""

import random
from collections.abc import Iterator
from itertools import product
from typing import Final

import pytest

from packages.config import AssetCriticalityLevel
from packages.response import (
    CRITICALITY_LEVELS,
    DECISIONS,
    DISRUPTIVE_DECISIONS,
    BaselinePolicyEngine,
    PolicyInput,
    Recommendation,
    ResponsePolicy,
    disruption_rank,
    score_band,
)
from tests.unit.response.helpers import CUSTOM, DEFAULT, inputs, neighbours

CONTAINMENT: Final = frozenset({"rate_limit", "block", "isolate", "deploy_honeypot"})
LADDER: Final = ("no_action", "monitor", "alert", "rate_limit", "block", "isolate")


def rank(level: AssetCriticalityLevel) -> int:
    return CRITICALITY_LEVELS.index(level)


def escalation_factor(policy: ResponsePolicy, given: PolicyInput) -> bool:
    """Whether any escalation factor applies to the score band of ``given``."""
    band = score_band(given.anomaly_score, policy)
    return (
        given.known_threat
        or given.recent_alert_count >= policy.repeat_alert_count
        or (band >= 1 and rank(given.asset_criticality) >= rank(policy.escalate_min_criticality))
    )


def check_invariants(policy: ResponsePolicy, given: PolicyInput, result: Recommendation) -> None:
    """Every rule of the baseline policy, restated from the inputs."""
    decision = result.decision
    band = score_band(given.anomaly_score, policy)
    escalated = escalation_factor(policy, given) and band < 4

    # Recommendation only; disruptive exactly for the three disruptive decisions.
    assert result.execution == "recommendation_only"
    assert result.disruptive is (decision in DISRUPTIVE_DECISIONS)
    assert result.inputs == given
    assert result.policy_version == policy.version
    # Explanations: the score band first, no repetition.
    assert result.reason_codes[0].startswith("SCORE_")
    assert len(set(result.reason_codes)) == len(result.reason_codes)
    # Nothing without a reason: no_action exactly when nothing calls for attention.
    assert (decision == "no_action") == (band == 0 and not escalated)
    # At most one escalation step; the decision never exceeds it.
    ceiling = band if band >= 4 else band + (1 if escalated else 0)
    if decision in LADDER:
        assert LADDER.index(decision) <= ceiling
    # Containment needs confidence.
    if decision in CONTAINMENT:
        assert given.confidence >= policy.containment_min_confidence
    if decision in {"rate_limit", "block", "isolate"}:
        assert ceiling >= 3
    if decision == "block":
        assert given.confidence >= policy.block_min_confidence
    # Isolation: score itself, confidence, corroboration, criticality.
    if decision == "isolate":
        assert given.anomaly_score >= policy.isolate_score
        assert given.confidence >= policy.isolate_min_confidence
        assert given.known_threat or given.recent_alert_count >= policy.isolate_min_recent_alerts
        assert rank(given.asset_criticality) <= rank(policy.isolate_max_criticality)
    # Deception: opt-in, unknown threats, bounded criticality, its own confidence.
    if decision == "deploy_honeypot":
        assert policy.honeypot_enabled
        assert not given.known_threat
        assert rank(given.asset_criticality) <= rank(policy.honeypot_max_criticality)
        assert given.confidence >= policy.honeypot_min_confidence
        assert ceiling >= 3
    # Monitor/alert are never confidence-gated; low-score bands keep them.
    if band in (1, 2) and not escalated:
        assert decision == LADDER[band]


def grid(policy: ResponsePolicy) -> Iterator[PolicyInput]:
    """Every input combination at, just below and just above every boundary."""
    scores = sorted(
        {0.0, 1.0}
        | {
            value
            for threshold in (
                policy.monitor_score,
                policy.alert_score,
                policy.rate_limit_score,
                policy.block_score,
                policy.isolate_score,
            )
            for value in neighbours(threshold)
            if 0 <= value <= 1
        }
    )
    confidences = sorted(
        {0.0, 1.0}
        | {
            value
            for gate in (
                policy.containment_min_confidence,
                policy.block_min_confidence,
                policy.isolate_min_confidence,
                policy.honeypot_min_confidence,
            )
            for value in neighbours(gate)
            if 0 <= value <= 1
        }
    )
    counts = sorted(
        {0}
        | {
            max(count + delta, 0)
            for count in (policy.repeat_alert_count, policy.isolate_min_recent_alerts)
            for delta in (-1, 0, 1)
        }
    )
    for score, confidence, known, level, alerts in product(
        scores, confidences, (False, True), CRITICALITY_LEVELS, counts
    ):
        yield inputs(
            score,
            confidence=confidence,
            known_threat=known,
            asset_criticality=level,
            recent_alert_count=alerts,
        )


DECEPTIVE_DEFAULT: Final = ResponsePolicy.model_validate(
    {**DEFAULT.model_dump(), "honeypot_enabled": True}
)


@pytest.mark.parametrize(
    "policy", [DEFAULT, DECEPTIVE_DEFAULT, CUSTOM], ids=["default", "deception", "custom"]
)
def test_invariants_hold_on_every_boundary_combination(policy: ResponsePolicy) -> None:
    engine = BaselinePolicyEngine(policy)
    seen: set[str] = set()
    checked = 0
    for given in grid(policy):
        result = engine.recommend(given)
        check_invariants(policy, given, result)
        assert engine.recommend(given) == result  # deterministic
        seen.add(result.decision)
        checked += 1
    assert checked >= 5_000  # the grid really is exhaustive, not trivially small
    expected = set(DECISIONS) if policy.honeypot_enabled else set(DECISIONS) - {"deploy_honeypot"}
    assert seen == expected  # every reachable decision was exercised


def random_policy(rng: random.Random) -> ResponsePolicy:
    """A random valid policy: increasing thresholds, non-decreasing gates."""
    thresholds = sorted(rng.sample(range(1, 100), 5))
    gates = sorted(rng.uniform(0, 1) for _ in range(3))
    return ResponsePolicy(
        revision=f"r{rng.randrange(1000)}",
        monitor_score=thresholds[0] / 100,
        alert_score=thresholds[1] / 100,
        rate_limit_score=thresholds[2] / 100,
        block_score=thresholds[3] / 100,
        isolate_score=thresholds[4] / 100,
        containment_min_confidence=gates[0],
        block_min_confidence=gates[1],
        isolate_min_confidence=gates[2],
        repeat_alert_count=rng.randint(1, 20),
        isolate_min_recent_alerts=rng.randint(1, 20),
        escalate_min_criticality=rng.choice(CRITICALITY_LEVELS),
        isolate_max_criticality=rng.choice(CRITICALITY_LEVELS),
        honeypot_enabled=rng.random() < 0.5,
        honeypot_max_criticality=rng.choice(CRITICALITY_LEVELS),
        honeypot_min_confidence=rng.uniform(0, 1),
    )


def random_input(rng: random.Random) -> PolicyInput:
    return inputs(
        rng.random(),
        confidence=rng.random(),
        known_threat=rng.random() < 0.3,
        asset_criticality=rng.choice(CRITICALITY_LEVELS),
        recent_alert_count=rng.randint(0, 25),
    )


def test_invariants_hold_for_random_policies_and_inputs() -> None:
    rng = random.Random(20260927)
    for _ in range(150):
        policy = random_policy(rng)
        engine = BaselinePolicyEngine(policy)
        for _ in range(150):
            given = random_input(rng)
            check_invariants(policy, given, engine.recommend(given))


# ---------------------------------------------------------------------------- monotonicity
# Without deception, more evidence never produces a weaker recommendation. (Deception
# replaces a containment decision by an alternative, so it is excluded; criticality is
# deliberately not monotonic: critical assets are never isolated automatically.)


def strength(result: Recommendation) -> int:
    return disruption_rank(result.decision)


@pytest.mark.parametrize("policy", [DEFAULT, CUSTOM.model_copy(update={"honeypot_enabled": False})])
def test_more_evidence_never_weakens_the_recommendation(policy: ResponsePolicy) -> None:
    engine = BaselinePolicyEngine(policy)
    rng = random.Random(7)
    for _ in range(3000):
        base = random_input(rng)
        result = engine.recommend(base)
        for stronger in (
            base.model_copy(update={"anomaly_score": min(1.0, base.anomaly_score + rng.random())}),
            base.model_copy(update={"confidence": min(1.0, base.confidence + rng.random())}),
            base.model_copy(
                update={"recent_alert_count": base.recent_alert_count + rng.randint(1, 10)}
            ),
            base.model_copy(update={"known_threat": True}),
        ):
            assert strength(engine.recommend(stronger)) >= strength(result), (base, stronger)


def test_criticality_is_deliberately_not_monotonic() -> None:
    engine = BaselinePolicyEngine(DEFAULT)
    high = engine.recommend(inputs(0.95, known_threat=True, asset_criticality="high"))
    critical = engine.recommend(inputs(0.95, known_threat=True, asset_criticality="critical"))
    assert (high.decision, critical.decision) == ("isolate", "block")
