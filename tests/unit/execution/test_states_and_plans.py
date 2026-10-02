"""The one state machine and the action registry (Step 4.1)."""

from itertools import product

import pytest

from packages.execution import (
    ACTION_REGISTRY,
    ACTION_TYPES,
    HIGH_IMPACT_ACTIONS,
    NEVER_AUTOMATIC,
    RESPONSE_STATUSES,
    SAFE_EFFECTS,
    TRANSITIONS,
    InvalidRequestError,
    InvalidTransitionError,
    can_transition,
    ensure_transition,
    resolve_action,
)
from packages.execution.contracts import FINAL_STATUSES, WORK_STATUSES
from packages.execution.plans import parameters_for, severity_of
from packages.response import ACTIVE_RESPONSES, DECISIONS

ALLOWED = {(current, target) for current, targets in TRANSITIONS.items() for target in targets}


def test_the_action_domain_is_phase_3s_without_no_action() -> None:
    assert tuple(decision for decision in DECISIONS if decision != "no_action") == ACTION_TYPES
    assert tuple(ACTION_REGISTRY) == ACTION_TYPES


def test_high_impact_actions_are_exactly_the_active_responses() -> None:
    assert HIGH_IMPACT_ACTIONS == ACTIVE_RESPONSES
    assert {"block", "isolate", "deploy_honeypot"} == NEVER_AUTOMATIC


@pytest.mark.parametrize(
    "value",
    ["no_action", "ISOLATE", "Block", " block", "quarantine", "shutdown", "", None, 3, b"block"],
)
def test_only_the_six_exact_action_names_resolve(value: object) -> None:
    with pytest.raises(InvalidRequestError):
        resolve_action(value)


@pytest.mark.parametrize("action", ACTION_TYPES)
def test_every_plan_runs_safe_effects_first_and_at_most_one_gated_effect_last(action: str) -> None:
    spec = resolve_action(action)
    gated = [effect for effect in spec.effects if effect.gated]
    assert all(effect.name in SAFE_EFFECTS for effect in spec.safe_effects)
    assert spec.effects[0].name == "log_event"
    if spec.impact == "high":
        assert [effect.name for effect in gated] == [action]
        assert spec.effects[-1].gated
        assert spec.reversibility in {"reversible", "partially_reversible"}
        assert spec.approve_permission is not None
    else:
        assert gated == []
        assert spec.reversibility == "not_applicable"
        assert spec.approve_permission is None
    effects = spec.describe()["effects"]
    assert isinstance(effects, list)
    assert effects[0] == {
        "effect": "log_event",
        "scope": "internal",
        "reversibility": "not_applicable",
    }


def test_isolation_needs_the_isolation_approval_permission() -> None:
    assert resolve_action("isolate").approve_permission == "responses:approve_isolation"
    assert {resolve_action(a).approve_permission for a in ("rate_limit", "block")} == {
        "responses:approve"
    }


def test_alert_severity_rises_with_the_action() -> None:
    assert [severity_of(action) for action in ACTION_TYPES] == [
        "low",
        "medium",
        "high",
        "high",
        "high",
        "critical",
    ]


def test_parameters_come_from_configuration_only_for_their_action() -> None:
    kwargs = {
        "rate_limit_per_minute": 30,
        "block_duration_seconds": 600,
        "honeypot_template": "http-decoy",
        "monitoring_seconds": 900,
    }
    assert parameters_for("rate_limit", **kwargs).model_dump(exclude_none=True) == {  # type: ignore[arg-type]
        "limit_per_minute": 30
    }
    assert parameters_for("block", **kwargs).model_dump(exclude_none=True) == {  # type: ignore[arg-type]
        "duration_seconds": 600,
        "scope": "inbound",
    }
    assert parameters_for("isolate", **kwargs).model_dump(exclude_none=True) == {  # type: ignore[arg-type]
        "mode": "network_quarantine"
    }
    assert parameters_for("alert", **kwargs).model_dump(exclude_none=True) == {}  # type: ignore[arg-type]


def test_every_status_has_transitions_and_final_ones_have_none() -> None:
    assert set(TRANSITIONS) == set(RESPONSE_STATUSES)
    for status in FINAL_STATUSES:
        assert TRANSITIONS[status] == frozenset()
    assert WORK_STATUSES.isdisjoint(FINAL_STATUSES)


@pytest.mark.parametrize(("current", "target"), sorted(product(RESPONSE_STATUSES, repeat=2)))
def test_exactly_the_listed_transitions_are_allowed(current: str, target: str) -> None:
    allowed = (current, target) in ALLOWED
    assert can_transition(current, target) is allowed  # type: ignore[arg-type]
    if allowed:
        ensure_transition(current, target)  # type: ignore[arg-type]
    else:
        with pytest.raises(InvalidTransitionError, match=f"from {current} to {target}"):
            ensure_transition(current, target)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("current", "target"),
    [
        ("recommended", "successful"),
        ("pending_approval", "executing"),
        ("cancelled", "approved"),
        ("rolled_back", "rolling_back"),
        ("successful", "rolled_back"),
        ("executing", "approved"),
    ],
)
def test_shortcuts_around_approval_execution_or_rollback_are_impossible(
    current: str, target: str
) -> None:
    with pytest.raises(InvalidTransitionError):
        ensure_transition(current, target)  # type: ignore[arg-type]
