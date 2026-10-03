"""Learning eligibility and ``action-outcome-v1``: what counts, and what never does."""

import random
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest

from packages.immune_memory import Fingerprint, sample_success
from packages.immune_memory.learning import (
    UNFINISHED_RESPONSE_STATUSES,
    ResponseFacts,
    ThreatFacts,
    blocker,
    classification_of,
    conclude,
    decisive_response,
    outcome_of,
)

NOW = datetime(2026, 10, 2, 12, tzinfo=UTC)
FINGERPRINT = Fingerprint.of("behavior", 1, "a" * 64)


def response(
    action: str = "block",
    status: str = "successful",
    reason: str | None = None,
    *,
    dry_run: bool = False,
    started: bool = True,
    minute: int = 0,
) -> ResponseFacts:
    created = NOW - timedelta(hours=1) + timedelta(minutes=minute)
    return ResponseFacts(
        id=uuid4(),
        action_type=action,
        status=status,
        status_reason=reason,
        dry_run=dry_run,
        started_at=created + timedelta(seconds=5) if started else None,
        created_at=created,
        updated_at=created + timedelta(seconds=30),
        rollback_requested_by=None,
    )


def threat(status: str = "resolved", *, changed_ago: timedelta = timedelta(hours=1)) -> ThreatFacts:
    return ThreatFacts(
        id=UUID(int=7),
        host_id="lab-host-01",
        status=status,
        severity="high",
        threat_type="anomaly",
        first_seen=NOW - timedelta(hours=3),
        last_seen=NOW - timedelta(hours=2),
        updated_at=NOW - changed_ago,
    )


@pytest.mark.parametrize(
    ("facts", "expected"),
    [
        (response(), "verified_success"),
        (response(dry_run=True), "simulated"),
        (response("rate_limit", "successful", dry_run=True, started=False), "simulated"),
        (response(status="failed", reason="execution_failed"), "execution_failed"),
        (response(status="failed", reason="attempts_exhausted"), "execution_failed"),
        (response(status="failed", reason="safety_gate_denied"), "not_executed"),
        (response(status="failed", reason="threat_closed"), "not_executed"),
        (response(status="failed", reason="action_disabled"), "not_executed"),
        # ADIS-P45-010: a broken contract after the start says nothing about the action's
        # effect (ADIS's own record failed): never a sample, neither success nor failure.
        (response(status="failed", reason="integrity_failure"), "not_executed"),
        (response(status="failed", reason="invalid_request", started=False), "not_executed"),
        (response(status="cancelled", reason="approval_rejected", started=False), "not_executed"),
        (response(status="cancelled", reason="safety_gate_denied", started=False), "not_executed"),
        (response(status="rolled_back", reason="verification_failed"), "compensated"),
        (response(status="rolled_back", reason="partial_effect"), "compensated"),
        (response(status="rolled_back", reason="rollback_requested"), "rolled_back"),
        (response(status="rollback_failed", reason="rollback_execution_failed"), "rollback_failed"),
        (response(status="rollback_failed", reason="safety_gate_denied"), "rollback_failed"),
        (response(status="successful", started=False), "not_executed"),  # never executed
    ],
)
def test_action_outcome_v1(facts: ResponseFacts, expected: str) -> None:
    assert outcome_of(facts) == expected


def test_executed_is_not_effective() -> None:
    """Only a verified, standing effect of a real execution is a success."""
    outcomes = {
        "verified_success": True,
        "execution_failed": False,
        "compensated": False,
        "rolled_back": False,  # every rollback counts against the action
        "rollback_failed": False,
        "simulated": None,  # recorded, never sampled
        "not_executed": None,
    }
    for outcome, expected in outcomes.items():
        assert sample_success("verified_threat", outcome) is expected  # type: ignore[arg-type]
        assert sample_success("false_positive", outcome) is None  # type: ignore[arg-type]


def test_the_decisive_response_is_the_last_real_containment() -> None:
    first = response("rate_limit", minute=0)
    escalation = response("block", minute=10)
    note = response("alert", minute=20)
    assert decisive_response([escalation, note, first]) == escalation
    simulated = response("block", dry_run=True, minute=30)
    assert decisive_response([first, simulated]) == first  # real beats later dry runs
    never = response("isolate", status="cancelled", started=False, minute=40)
    assert decisive_response([simulated, never]) == never  # no real one: the last one
    assert decisive_response([note, response("monitor")]) is None


def test_classifications() -> None:
    assert classification_of("resolved") == "verified_threat"
    assert classification_of("false_positive") == "false_positive"
    for status in ("open", "investigating", "contained"):
        assert classification_of(status) == "retracted"


def test_only_classified_settled_threats_with_finished_responses_are_learned() -> None:
    settle = 300.0
    finished = [response()]
    for status in ("open", "investigating", "contained"):
        assert (
            blocker(threat(status), finished, now=NOW, settle_seconds=settle, learned=False)
            == "not_classified"
        )
    for status in sorted(UNFINISHED_RESPONSE_STATUSES):
        pending = [response(), response(status=status, minute=5)]
        assert (
            blocker(threat(), pending, now=NOW, settle_seconds=settle, learned=False)
            == "responses_unfinished"
        )
    recent = threat(changed_ago=timedelta(seconds=10))
    assert blocker(recent, finished, now=NOW, settle_seconds=settle, learned=False) == "not_settled"
    for status in ("resolved", "false_positive"):
        assert (
            blocker(threat(status), finished, now=NOW, settle_seconds=settle, learned=False) is None
        )
    assert blocker(threat("resolved"), [], now=NOW, settle_seconds=settle, learned=False) is None
    # A learned threat that was reopened must be retracted (once settled).
    assert blocker(threat("open"), finished, now=NOW, settle_seconds=settle, learned=True) is None


def test_conclusions_are_deterministic_and_order_independent() -> None:
    responses = [
        response("rate_limit", minute=0),
        response("block", minute=10),
        response("alert", minute=20),
    ]
    baseline = conclude(threat(), responses, FINGERPRINT)
    shuffled = list(responses)
    for seed in range(10):
        random.Random(seed).shuffle(shuffled)
        assert conclude(threat(), shuffled, FINGERPRINT).evidence_sha256 == baseline.evidence_sha256
    # Watermarks are not evidence: an unrelated edit of the threat changes nothing.
    touched = replace(threat(), updated_at=NOW)
    assert conclude(touched, responses, FINGERPRINT).evidence_sha256 == baseline.evidence_sha256
    # Anything that changes what was learned changes the hash.
    rolled = [
        *responses[:1],
        replace(responses[1], status="rolled_back", status_reason="rollback_requested"),
        responses[2],
    ]
    changes = [
        conclude(threat("false_positive"), responses, FINGERPRINT),
        conclude(replace(threat(), severity="critical"), responses, FINGERPRINT),
        conclude(threat(), rolled, FINGERPRINT),
        conclude(threat(), responses, Fingerprint.of("behavior", 1, "b" * 64)),
    ]
    assert len({baseline.evidence_sha256, *(c.evidence_sha256 for c in changes)}) == 5
    assert (baseline.classification, baseline.action, baseline.outcome) == (
        "verified_threat",
        "block",
        "verified_success",
    )


def test_a_false_positive_records_its_response_but_never_samples_it() -> None:
    conclusion = conclude(threat("false_positive"), [response()], FINGERPRINT)
    assert (conclusion.classification, conclusion.action, conclusion.outcome) == (
        "false_positive",
        "block",
        "verified_success",
    )
    assert sample_success(conclusion.classification, conclusion.outcome) is None


def test_a_retraction_carries_no_response() -> None:
    conclusion = conclude(threat("open"), [response()], FINGERPRINT)
    assert conclusion.classification == "retracted"
    assert (conclusion.response, conclusion.action, conclusion.outcome) == (None, None, None)
