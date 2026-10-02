"""The simulated lab controller, notifications and the response engine's settings."""

import json
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from apps.response_engine.lab import SimulatedLabController, UnknownLabTargetError, check_permit
from apps.response_engine.notifications import (
    LogNotificationProvider,
    OutgoingNotification,
    bounded,
)
from apps.response_engine.settings import (
    ResponseEngineServiceSettings,
    config_version,
    safety_configuration,
)
from packages.config import Environment, ResponseEngineSettings
from packages.config.sections import _RESPONSE_ACTIONS, OperatorRole
from packages.execution import ACTION_TYPES, GateFacts, ResponseTarget, evaluate, issue_permit
from packages.execution.errors import IntegrityError
from packages.execution.safety import MutationPermit
from packages.security import ROLES

HOST = "lab-host-01"


def permit(
    action: str = "block",
    *,
    execution: str = "adis-response-1",
    target: str = HOST,
    purpose: str = "execution",
) -> MutationPermit:
    report = evaluate(
        GateFacts(
            purpose=purpose,  # type: ignore[arg-type]
            impact="high",
            approval_mode="human_required",
            target_valid=True,
            eligible=True,
            fresh=True,
            precondition_failures=(),
            lab_mode=True,
            target_allowlisted=True,
            authorized=True,
            approval="approved" if purpose == "execution" else "not_required",
            claimed=True,
            dry_run=False,
        )
    )
    return issue_permit(
        report,
        response_id=uuid4(),
        action=action,  # type: ignore[arg-type]
        target=ResponseTarget(target_id=target),
        execution_id=execution,
    )


async def test_apply_and_remove_are_idempotent_and_observable(tmp_path: Path) -> None:
    lab = SimulatedLabController([HOST], state_path=tmp_path / "lab.json")
    first = await lab.apply(
        permit(),
        action="block",
        target_id=HOST,
        execution_id="adis-response-1",
        parameters={"duration_seconds": 600, "scope": "inbound"},
    )
    again = await lab.apply(
        permit(),
        action="block",
        target_id=HOST,
        execution_id="adis-response-1",
        parameters={"duration_seconds": 600, "scope": "inbound"},
    )

    state = await lab.describe(HOST)
    assert again == first
    assert state.facet("block") == ["adis-response-1"]
    assert state.summary()["inbound_blocked"] is True
    assert first.expires_at is not None

    removal = permit(purpose="rollback")
    assert await lab.remove(removal, action="block", target_id=HOST, execution_id="adis-response-1")
    assert not await lab.remove(
        removal, action="block", target_id=HOST, execution_id="adis-response-1"
    )
    assert (await lab.describe(HOST)).facet("block") == []


async def test_the_state_survives_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "lab.json"
    lab = SimulatedLabController([HOST], state_path=path)
    await lab.apply(
        permit("isolate"),
        action="isolate",
        target_id=HOST,
        execution_id="adis-response-1",
        parameters={"mode": "network_quarantine"},
    )

    restarted = SimulatedLabController([HOST], state_path=path)

    assert (await restarted.describe(HOST)).summary()["isolated"] is True
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == 1


async def test_mutations_without_a_matching_permit_are_refused(tmp_path: Path) -> None:
    lab = SimulatedLabController([HOST], state_path=None)
    with pytest.raises(IntegrityError, match="need a permit"):
        await lab.apply(None, action="block", target_id=HOST, execution_id="x", parameters={})  # type: ignore[arg-type]
    with pytest.raises(IntegrityError, match="does not match"):
        await lab.apply(
            permit("block"),
            action="isolate",
            target_id=HOST,
            execution_id="adis-response-1",
            parameters={},
        )
    with pytest.raises(IntegrityError, match="does not match"):
        await lab.remove(
            permit("block"), action="block", target_id=HOST, execution_id="adis-response-1"
        )  # an apply permit cannot remove
    assert (await lab.describe(HOST)).controls == ()


async def test_only_inventory_targets_exist(tmp_path: Path) -> None:
    lab = SimulatedLabController([HOST], state_path=None)
    with pytest.raises(UnknownLabTargetError):
        await lab.describe("corp-host-77")
    with pytest.raises(UnknownLabTargetError):
        await lab.apply(
            permit(target="corp-host-77"),
            action="block",
            target_id="corp-host-77",
            execution_id="adis-response-1",
            parameters={},
        )


def test_check_permit_accepts_only_the_named_mutation() -> None:
    issued = permit()
    check_permit(
        issued, action="block", target_id=HOST, execution_id="adis-response-1", purpose="apply"
    )
    with pytest.raises(IntegrityError):
        check_permit(
            object(),
            action="block",
            target_id=HOST,
            execution_id="adis-response-1",
            purpose="apply",
        )


async def test_the_log_provider_is_internal_and_logs_no_secret(
    caplog: pytest.LogCaptureFixture,
) -> None:
    provider = LogNotificationProvider()
    caplog.set_level("WARNING")
    receipt = await provider.deliver(
        OutgoingNotification(
            notification_id=uuid4(),
            response_id=uuid4(),
            kind="alert",
            subject=bounded("token=abc123secret something", 200),
            body="body",
            trace_id="0af7651916cd43dd8448eb211c80319c",
            host_id=HOST,
        )
    )
    assert receipt.delivered
    assert provider.external is False
    assert "abc123secret" not in caplog.text


def test_bounded_text_is_scrubbed_and_cut() -> None:
    assert bounded("x" * 300, 200).endswith("…")
    assert len(bounded("x" * 300, 200)) == 200
    assert "hunter2" not in bounded("password=hunter2", 200)


# ---------------------------------------------------------------------------- settings


def settings(**values: Any) -> ResponseEngineSettings:  # noqa: ANN401
    return ResponseEngineSettings.model_validate({"app_env": Environment.TEST, **values})


def test_the_defaults_are_safe() -> None:
    defaults = settings()
    assert defaults.response_lab_mode is False
    assert defaults.lab_targets() == frozenset()
    assert defaults.enabled_actions() == {"monitor", "alert"}
    assert defaults.response_operators == {}
    for action in ("rate_limit", "deploy_honeypot", "block", "isolate"):
        assert defaults.approval_mode_of(action) == "disabled"
    assert defaults.approval_mode_of("alert") == "automatic"


def test_an_enabled_high_impact_action_needs_a_human_by_default() -> None:
    enabled = settings(response_enabled_actions="monitor,alert,block,rate_limit")
    assert enabled.approval_mode_of("block") == "human_required"
    assert enabled.approval_mode_of("rate_limit") == "human_required"
    assert (
        settings(
            response_enabled_actions="none", response_automatic_actions="none"
        ).enabled_actions()
        == set()
    )


@pytest.mark.parametrize("automatic", ["monitor,alert,block", "isolate", "deploy_honeypot"])
def test_disruptive_actions_can_never_be_automatic(automatic: str) -> None:
    with pytest.raises(ValidationError, match="always need a human approval"):
        settings(
            response_enabled_actions="monitor,alert,block,isolate,deploy_honeypot",
            response_automatic_actions=automatic,
        )


def test_automatic_actions_must_be_enabled() -> None:
    with pytest.raises(ValidationError, match="only list enabled actions"):
        settings(response_automatic_actions="monitor,alert,rate_limit")
    assert (
        settings(
            response_enabled_actions="monitor,alert,rate_limit",
            response_automatic_actions="monitor,alert,rate_limit",
        ).approval_mode_of("rate_limit")
        == "automatic"
    )


@pytest.mark.parametrize(
    ("enabled", "automatic"),
    [("monitor,alert", "none"), ("monitor,alert", "monitor"), ("alert,block", "none")],
)
def test_enabled_safe_actions_never_wait_for_a_human(enabled: str, automatic: str) -> None:
    """A human-required monitor or alert would run unapproved anyway (ADIS-P4-009)."""
    with pytest.raises(ValidationError, match="never wait for a human"):
        settings(response_enabled_actions=enabled, response_automatic_actions=automatic)


@pytest.mark.parametrize(
    ("enabled", "automatic"),
    [("none", "none"), ("alert", "alert"), ("monitor,alert,block", "monitor,alert")],
)
def test_safe_actions_are_automatic_or_disabled(enabled: str, automatic: str) -> None:
    loaded = settings(response_enabled_actions=enabled, response_automatic_actions=automatic)
    for action in ("monitor", "alert"):
        assert loaded.approval_mode_of(action) in {"automatic", "disabled"}


def test_the_execution_timeout_outlasts_the_lab_calls_of_a_step() -> None:
    """Reconciliation must not take over a step whose lab calls still run (ADIS-P4-013)."""
    with pytest.raises(ValidationError, match="at least 4 times"):
        settings(response_execution_timeout_seconds=30, response_adapter_timeout_seconds=10)
    assert settings(
        response_execution_timeout_seconds=40, response_adapter_timeout_seconds=10
    ).response_execution_timeout_seconds == pytest.approx(40)


@pytest.mark.parametrize("value", ["no_action", "Block", "shutdown", "alert,alert", "*"])
def test_unknown_actions_are_refused(value: str) -> None:
    with pytest.raises(ValidationError):
        settings(response_enabled_actions=value)


@pytest.mark.parametrize(
    "targets", ["*", "lab-*", "lab-host-0?", "10.0.0.0/8", "lab host", "lab-1,lab-1", "[lab]"]
)
def test_the_allowlist_takes_exact_host_ids_only(targets: str) -> None:
    with pytest.raises(ValidationError):
        settings(response_lab_targets=targets)


def test_lab_mode_is_refused_in_production_and_needs_a_state_file(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="RESPONSE_LAB_STATE_PATH"):
        settings(response_lab_mode=True)
    with pytest.raises(ValidationError, match="refused in production"):
        ResponseEngineSettings.model_validate(
            {
                "app_env": Environment.PRODUCTION,
                "response_lab_mode": True,
                "response_lab_state_path": tmp_path / "lab.json",
            }
        )
    lab = settings(
        response_lab_mode=True,
        response_lab_state_path=tmp_path / "lab.json",
        response_lab_targets="lab-host-01, lab-host-02",
    )
    assert lab.lab_targets() == {"lab-host-01", "lab-host-02"}


@pytest.mark.parametrize("operators", [{"system:x": "admin"}, {"alice": "root"}, {"a b": "viewer"}])
def test_operators_are_validated(operators: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        settings(response_operators=operators)


def test_the_config_vocabularies_match_the_shared_contracts() -> None:
    assert _RESPONSE_ACTIONS == ACTION_TYPES
    assert set(OperatorRole.__args__) == set(ROLES)  # type: ignore[attr-defined]


def test_the_config_version_changes_with_every_safety_setting(tmp_path: Path) -> None:
    def service(**values: Any) -> ResponseEngineServiceSettings:  # noqa: ANN401
        return ResponseEngineServiceSettings.model_validate(
            {
                "app_env": Environment.TEST,
                "supabase_db_url": "postgresql://u:p@127.0.0.1:1/db",
                **values,
            }
        )

    base = config_version(service())
    assert base == config_version(service())
    for change in (
        {"dry_run": False},
        {"response_lab_mode": True, "response_lab_state_path": tmp_path / "x.json"},
        {"response_lab_targets": "lab-host-01"},
        {"response_enabled_actions": "monitor,alert,block"},
        {"response_operators": {"alice": "analyst"}},
        {"response_approval_ttl_seconds": 600},
    ):
        assert config_version(service(**change)) != base, change
    assert "supabase_db_url" not in json.dumps(safety_configuration(service()))
