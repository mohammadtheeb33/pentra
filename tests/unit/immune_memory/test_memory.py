"""Memory aggregates: impossible states refused, incremental equals recomputed, best action."""

import random
from fractions import Fraction
from typing import get_args

import pytest
from pydantic import ValidationError

from packages.immune_memory import (
    ACTION_OUTCOMES,
    BEST_ACTION_MIN_SAMPLES,
    CONTAINMENT_ACTIONS,
    SAMPLE_OUTCOMES,
    ActionStats,
    Aggregate,
    Classification,
    ContainmentAction,
    Contribution,
    Severity,
    best_action,
    sample_success,
)
from packages.response import DECISIONS

SEVERITIES: tuple[Severity, ...] = get_args(Severity)


def verified(
    action: ContainmentAction | None = None,
    success: bool | None = None,
    severity: Severity = "high",
) -> Contribution:
    return Contribution(
        classification="verified_threat", severity=severity, action=action, action_success=success
    )


def false_positive(action: ContainmentAction | None = None) -> Contribution:
    return Contribution(classification="false_positive", severity="low", action=action)


def stats(**values: tuple[int, int]) -> dict[ContainmentAction, ActionStats]:
    result = {action: ActionStats() for action in CONTAINMENT_ACTIONS}
    for action, (samples, successes) in values.items():
        assert action in CONTAINMENT_ACTIONS
        result[action] = ActionStats(samples=samples, successes=successes)
    return result


def test_containment_actions_follow_the_disruption_order() -> None:
    assert tuple(sorted(CONTAINMENT_ACTIONS, key=DECISIONS.index)) == CONTAINMENT_ACTIONS


def test_an_empty_aggregate_and_one_encounter_of_each_kind() -> None:
    assert Aggregate().best_action is None
    assert Aggregate().false_positive_ratio is None
    assert Aggregate().mean_severity_rank is None
    one = Aggregate.of([verified("block", True, severity="critical")])
    assert (one.encounter_count, one.verified_threat_count, one.false_positive_count) == (1, 1, 0)
    assert one.actions["block"] == ActionStats(samples=1, successes=1)
    assert (one.response_sample_count, one.severity_rank_sum) == (1, 4)
    fp = Aggregate.of([false_positive("block")])
    assert (fp.encounter_count, fp.false_positive_count, fp.response_sample_count) == (1, 1, 0)
    assert fp.false_positive_ratio == Fraction(1)
    assert Aggregate.of([Contribution(classification="retracted", severity="high")]) == Aggregate()


def test_impossible_aggregates_are_refused() -> None:
    impossible = [
        {"encounter_count": 1},
        {"encounter_count": 1, "verified_threat_count": 1, "false_positive_count": 1},
        {"verified_threat_count": -1, "encounter_count": -1},
        {"encounter_count": 1, "verified_threat_count": 1, "severity_rank_sum": 5},
        {"encounter_count": 1, "verified_threat_count": 1, "actions": stats(block=(2, 1))},
        {"actions": {"block": ActionStats()}},
    ]
    for values in impossible:
        with pytest.raises(ValidationError):
            Aggregate.model_validate(values)
    with pytest.raises(ValidationError):
        ActionStats(samples=1, successes=2)
    with pytest.raises(ValidationError):
        ActionStats(samples=-1)


def test_only_a_verified_threats_decisive_action_is_a_sample() -> None:
    with pytest.raises(ValidationError):
        Contribution(
            classification="false_positive", severity="low", action="block", action_success=True
        )
    with pytest.raises(ValidationError):
        Contribution(classification="verified_threat", severity="low", action_success=True)
    with pytest.raises(ValidationError):
        Contribution(
            classification="retracted", severity="low", action="block", action_success=False
        )
    for outcome in ACTION_OUTCOMES:
        assert sample_success("false_positive", outcome) is None
        assert sample_success("retracted", outcome) is None
        expected = (outcome == "verified_success") if outcome in SAMPLE_OUTCOMES else None
        assert sample_success("verified_threat", outcome) is expected
    assert sample_success("verified_threat", None) is None


def test_removing_what_was_never_counted_is_refused() -> None:
    with pytest.raises(ValidationError):
        Aggregate().replace(verified(), None)
    with pytest.raises(ValidationError):
        Aggregate.of([verified("block", False)]).replace(verified("block", True), None)


def test_supersession_moves_counts_between_classifications() -> None:
    before = Aggregate.of([verified("block", True), verified("block", True)])
    after = before.replace(verified("block", True), false_positive("block"))
    assert (after.verified_threat_count, after.false_positive_count) == (1, 1)
    assert after.actions["block"] == ActionStats(samples=1, successes=1)
    retracted = after.replace(
        false_positive("block"), Contribution(classification="retracted", severity="low")
    )
    assert (retracted.encounter_count, retracted.false_positive_count) == (1, 0)


def test_incremental_updates_equal_recomputation() -> None:
    """Random learning histories: replace() step by step == of(current encounters)."""
    rng = random.Random(5)
    classifications: tuple[Classification, ...] = ("verified_threat", "false_positive", "retracted")
    for _ in range(300):
        current: dict[int, Contribution] = {}
        aggregate = Aggregate()
        for _ in range(rng.randint(1, 40)):
            threat = rng.randint(0, 8)
            kind = rng.choice(classifications)
            action = rng.choice((None, *CONTAINMENT_ACTIONS))
            success = None
            if kind == "verified_threat" and action is not None and rng.random() < 0.8:
                success = rng.random() < 0.6
            new = Contribution(
                classification=kind,
                severity=rng.choice(SEVERITIES),
                action=action if kind != "retracted" else None,
                action_success=success,
            )
            aggregate = aggregate.replace(current.get(threat), new)
            current[threat] = new
            assert aggregate == Aggregate.of(current.values())
            ratio = aggregate.false_positive_ratio
            assert ratio is None or 0 <= ratio <= 1
            for item in aggregate.actions.values():
                assert 0 <= item.successes <= item.samples


def test_best_action_needs_enough_samples_and_a_majority() -> None:
    assert BEST_ACTION_MIN_SAMPLES == 3
    assert best_action(stats(block=(2, 2))) is None  # insufficient evidence
    assert best_action(stats(block=(3, 3))) == "block"
    assert best_action(stats(block=(3, 2))) == "block"  # 2 of 3 is a majority
    assert best_action(stats(block=(3, 1))) is None
    assert best_action(stats(block=(4, 2))) is None  # half is not a majority
    assert best_action(stats()) is None


def test_best_action_ranks_by_ratio_then_samples_then_least_disruption() -> None:
    assert best_action(stats(rate_limit=(3, 2), block=(3, 3))) == "block"  # higher ratio
    assert best_action(stats(rate_limit=(6, 6), isolate=(3, 3))) == "rate_limit"  # more samples
    assert (
        best_action(stats(block=(4, 4), rate_limit=(3, 3))) == "block"
    )  # equal ratio, more samples
    assert best_action(stats(block=(3, 3), rate_limit=(3, 3))) == "rate_limit"  # full tie
    assert best_action(stats(isolate=(5, 5), deploy_honeypot=(5, 5))) == "deploy_honeypot"
    # Exact ratios: 2/3 against 0.6666... computed as fractions, not floats.
    assert best_action(stats(block=(3, 2), isolate=(300, 199))) == "block"


def test_rates_are_exact_fractions_never_above_one() -> None:
    aggregate = Aggregate.of(
        [
            verified("block", True),
            verified("block", False),
            verified("block", True),
            false_positive(),
        ]
    )
    assert aggregate.actions["block"].ratio == Fraction(2, 3)
    assert aggregate.false_positive_ratio == Fraction(1, 4)
    assert aggregate.mean_severity_rank == Fraction(3)
