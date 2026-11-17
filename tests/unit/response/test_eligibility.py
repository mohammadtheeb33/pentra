"""The execution interlock: only calibrated, complete, trusted active responses may run."""

import random
from typing import get_args
from uuid import uuid4

import pytest

from packages.response import (
    ACTIVE_RESPONSES,
    DECISIONS,
    TIER_OF,
    Blocker,
    CalibrationView,
    Decision,
    Eligibility,
    EvidenceSources,
    assess,
)

CALIBRATION = CalibrationView(
    calibration_id=uuid4(),
    thresholds={"rate_limit": 0.6, "block": 0.7, "isolate": 0.8},
    same_detectors=True,
)
TRUSTED = EvidenceSources(exclusive=12, clients=("agent-1",))
PASSIVE: tuple[Decision, ...] = tuple(d for d in DECISIONS if d not in ACTIVE_RESPONSES)


def verdict(
    decision: Decision = "block",
    *,
    score: float = 0.95,
    degraded: bool = False,
    sources: EvidenceSources = TRUSTED,
    calibration: CalibrationView | None = CALIBRATION,
) -> Eligibility:
    return assess(
        decision, anomaly_score=score, degraded=degraded, sources=sources, calibration=calibration
    )


def test_a_calibrated_complete_trusted_active_response_is_eligible() -> None:
    result = verdict()

    assert (result.eligible, result.blockers) == (True, ())
    assert (result.tier, result.threshold) == ("block", 0.7)
    assert result.calibration_id == CALIBRATION.calibration_id


@pytest.mark.parametrize("decision", PASSIVE)
def test_passive_decisions_are_never_eligible_and_carry_no_blocker(decision: Decision) -> None:
    result = verdict(decision, calibration=None, sources=EvidenceSources(unbound=5))

    assert (result.eligible, result.blockers, result.tier) == (False, (), None)


@pytest.mark.parametrize(
    ("changes", "blocker"),
    [
        ({"calibration": None}, "DETECTION_NOT_CALIBRATED"),
        (
            {"calibration": CALIBRATION.model_copy(update={"same_detectors": False})},
            "CALIBRATION_MODEL_MISMATCH",
        ),
        (
            {
                "calibration": CALIBRATION.model_copy(
                    update={"thresholds": {"rate_limit": 0.6, "block": None, "isolate": None}}
                )
            },
            "NO_CALIBRATED_THRESHOLD",
        ),
        ({"score": 0.69}, "SCORE_BELOW_CALIBRATED_THRESHOLD"),
        ({"degraded": True}, "DEGRADED_DETECTION"),
        ({"sources": EvidenceSources()}, "NO_EVIDENCE"),
        ({"sources": EvidenceSources(exclusive=12, unbound=1)}, "UNTRUSTED_SOURCE_IN_EVIDENCE"),
        (
            {"sources": EvidenceSources(exclusive=12, untrusted_shared=1)},
            "UNTRUSTED_SOURCE_IN_EVIDENCE",
        ),
    ],
)
def test_each_missing_condition_blocks_with_its_reason(
    changes: dict[str, object], blocker: Blocker
) -> None:
    result = verdict(**changes)  # type: ignore[arg-type]

    assert result.eligible is False
    assert result.blockers == (blocker,)


def test_a_single_untrusted_event_among_many_trusted_ones_blocks() -> None:
    """Windowed features aggregate every event, so one foreign event could shape the score."""
    result = verdict(sources=EvidenceSources(exclusive=500, unbound=1))

    assert result.blockers == ("UNTRUSTED_SOURCE_IN_EVIDENCE",)


def test_explicitly_trusted_multi_host_sources_count_as_trusted() -> None:
    result = verdict(sources=EvidenceSources(trusted_shared=9, clients=("zeek.1",)))

    assert result.eligible


def test_a_honeypot_needs_the_block_tier_and_isolation_its_own() -> None:
    assert TIER_OF["deploy_honeypot"] == "block"
    assert verdict("deploy_honeypot", score=0.71).eligible
    assert verdict("isolate", score=0.79).blockers == ("SCORE_BELOW_CALIBRATED_THRESHOLD",)
    assert verdict("isolate", score=0.8).eligible
    assert verdict("rate_limit", score=0.6).eligible


def test_every_failure_is_reported_at_once() -> None:
    result = verdict(calibration=None, degraded=True, sources=EvidenceSources(unbound=3))

    assert result.blockers == (
        "DETECTION_NOT_CALIBRATED",
        "DEGRADED_DETECTION",
        "UNTRUSTED_SOURCE_IN_EVIDENCE",
    )


def test_invariants_hold_for_random_inputs() -> None:
    rng = random.Random(2026)
    vocabulary = set(get_args(Blocker))
    for _ in range(5_000):
        decision = rng.choice(DECISIONS)
        thresholds = {
            tier: None if rng.random() < 0.2 else rng.random()
            for tier in ("rate_limit", "block", "isolate")
        }
        calibration = (
            None
            if rng.random() < 0.3
            else CalibrationView(
                calibration_id=uuid4(),
                thresholds=thresholds,  # type: ignore[arg-type]
                same_detectors=rng.random() < 0.8,
            )
        )
        sources = EvidenceSources(
            exclusive=rng.choice((0, 0, 3)),
            trusted_shared=rng.choice((0, 2)),
            untrusted_shared=rng.choice((0, 0, 0, 1)),
            unbound=rng.choice((0, 0, 0, 1)),
        )
        result = assess(
            decision,
            anomaly_score=rng.random(),
            degraded=rng.random() < 0.2,
            sources=sources,
            calibration=calibration,
        )
        assert set(result.blockers) <= vocabulary
        assert result.eligible == (decision in ACTIVE_RESPONSES and not result.blockers)
        if result.eligible:
            assert calibration is not None
            assert calibration.same_detectors
            assert sources.trusted
            threshold = calibration.thresholds[TIER_OF[decision]]
            assert threshold is not None
        if decision not in ACTIVE_RESPONSES:
            assert result.blockers == ()


def test_a_restricted_v6_detection_blocks_an_otherwise_eligible_response() -> None:
    restricted = assess(
        "block",
        anomaly_score=0.95,
        degraded=False,
        sources=TRUSTED,
        calibration=CALIBRATION,
        restricted=True,
    )

    assert (restricted.eligible, restricted.blockers) == (False, ("DETECTION_RESTRICTED",))
    assert restricted.tier == "block"  # the severity and tier are unchanged


def test_a_restriction_never_applies_to_passive_decisions() -> None:
    passive = assess(
        "monitor",
        anomaly_score=0.95,
        degraded=False,
        sources=TRUSTED,
        calibration=CALIBRATION,
        restricted=True,
    )

    assert (passive.eligible, passive.blockers) == (False, ())
