"""Response contracts, identities and the error taxonomy (Step 4.1)."""

from uuid import uuid4

import pytest
from pydantic import ValidationError

from packages.execution import EffectResult, ResponseTarget, VerificationResult, classify
from packages.execution.contracts import ActionParameters, bounded_json
from packages.execution.errors import (
    ActionDisabledError,
    ApprovalRequiredError,
    DryRunViolationError,
    IntegrityError,
    InvalidRequestError,
    InvalidTransitionError,
    PartialEffectError,
    PermanentActionError,
    RollbackError,
    SafetyGateDeniedError,
    TransientInfrastructureError,
    VerificationError,
)
from packages.execution.identity import (
    effect_record_id,
    execution_id,
    idempotency_key,
    notification_id,
    response_id,
)
from packages.security.authorization import AuthorizationError

TARGET = ResponseTarget(target_id="lab-host-01")


def test_identities_are_deterministic_and_distinct() -> None:
    decision = uuid4()
    assert response_id(decision) == response_id(decision, 1)
    assert response_id(decision, 2) != response_id(decision, 1)
    key = idempotency_key(decision, "block", TARGET)
    assert len(key) == 64
    assert key == idempotency_key(decision, "block", TARGET)
    assert key != idempotency_key(decision, "isolate", TARGET)
    assert key != idempotency_key(decision, "block", ResponseTarget(target_id="lab-host-02"))
    assert key != idempotency_key(decision, "block", TARGET, 2)
    response = response_id(decision)
    assert execution_id(response) == f"adis-response-{response}"
    assert effect_record_id(response, "log_event") != effect_record_id(response, "create_alert")
    assert notification_id(response, "alert", "log") != notification_id(
        response, "approval_requested", "log"
    )
    with pytest.raises(ValueError, match="start at 1"):
        response_id(decision, 0)


@pytest.mark.parametrize("target", ["", " lab", "lab host", "lab;rm", "a" * 256, "-lab"])
def test_targets_are_canonical_host_ids(target: str) -> None:
    with pytest.raises(ValidationError):
        ResponseTarget(target_id=target)


def test_only_a_dry_run_effect_can_be_simulated() -> None:
    assert EffectResult(effect="block", outcome="simulated", dry_run=True).dry_run
    with pytest.raises(ValidationError, match="only a dry-run effect"):
        EffectResult(effect="block", outcome="simulated", dry_run=False)
    # Internal effects are applied in dry-run too: they are its output.
    assert EffectResult(effect="create_alert", outcome="applied", dry_run=True).outcome == "applied"


def test_effect_details_and_stored_json_are_bounded() -> None:
    with pytest.raises(ValidationError, match="too large"):
        EffectResult(effect="log_event", outcome="applied", dry_run=True, detail={"x": "y" * 9_000})
    summary = bounded_json({"big": "z" * 10_000, "other": 1})
    assert summary["truncated"] is True
    assert summary["keys"] == ["big", "other"]


def test_verification_counts_only_observed_or_not_applicable() -> None:
    assert VerificationResult(effect="block", outcome="verified").verified
    assert VerificationResult(effect="block", outcome="not_applicable").verified
    assert not VerificationResult(effect="block", outcome="not_verified").verified


def test_parameters_are_bounded() -> None:
    with pytest.raises(ValidationError):
        ActionParameters(duration_seconds=10)
    with pytest.raises(ValidationError):
        ActionParameters(template="custom-image:latest")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("error", "category"),
    [
        (InvalidRequestError("x"), "invalid_request"),
        (AuthorizationError("alice", "responses:approve"), "unauthorized"),
        (ApprovalRequiredError("x"), "approval_required"),
        (ActionDisabledError("x"), "action_disabled"),
        (DryRunViolationError("x"), "dry_run"),
        (SafetyGateDeniedError(["lab_mode"]), "safety_gate_denied"),
        (TransientInfrastructureError("x"), "transient"),
        (TimeoutError(), "transient"),
        (ConnectionError(), "transient"),
        (PermanentActionError("x"), "permanent"),
        (PartialEffectError("x"), "permanent"),
        (VerificationError("x"), "verification_failed"),
        (RollbackError("x"), "rollback_failed"),
        (IntegrityError("x"), "integrity"),
        (InvalidTransitionError("a", "b"), "integrity"),
        (ValueError("x"), "permanent"),
    ],
)
def test_every_failure_has_its_own_category(error: BaseException, category: str) -> None:
    assert classify(error) == category


def test_only_transient_failures_are_retryable() -> None:
    assert TransientInfrastructureError.retryable
    assert not PermanentActionError.retryable
    assert not VerificationError.retryable
