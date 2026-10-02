"""The central safety gate (Step 4.3): every gate denies alone; only ``execute`` mints a permit.

Also the static guarantees: nothing but the gate can construct a permit, and only the
engine and the lab controller touch adapter mutations, so normal runtime cannot reach the
lab around the gate.
"""

import ast
import dataclasses
from pathlib import Path
from typing import Any, Final
from uuid import uuid4

import pytest

from packages.execution import GateFacts, ResponseTarget, evaluate, issue_permit
from packages.execution.errors import DryRunViolationError, IntegrityError, SafetyGateDeniedError
from packages.execution.safety import (
    GATES,
    MutationPermit,
    external_delivery_allowed,
    governing_approval_mode,
)

ROOT: Final = Path(__file__).resolve().parents[3]
TARGET: Final = ResponseTarget(target_id="lab-host-01")


def facts(**changes: Any) -> GateFacts:  # noqa: ANN401
    """Every gate open for a high-impact execution."""
    base = GateFacts(
        purpose="execution",
        impact="high",
        approval_mode="human_required",
        target_valid=True,
        eligible=True,
        fresh=True,
        precondition_failures=(),
        lab_mode=True,
        target_allowlisted=True,
        authorized=True,
        approval="approved",
        claimed=True,
        dry_run=False,
    )
    return dataclasses.replace(base, **changes)


def permit(**changes: Any) -> MutationPermit:  # noqa: ANN401
    return issue_permit(
        evaluate(facts(**changes)),
        response_id=uuid4(),
        action="isolate",
        target=TARGET,
        execution_id="adis-response-1",
    )


def test_with_every_gate_open_the_outcome_is_execute() -> None:
    report = evaluate(facts())
    assert (report.outcome, report.failed) == ("execute", ())
    assert isinstance(permit(), MutationPermit)


@pytest.mark.parametrize(
    ("change", "gate"),
    [
        ({"approval_mode": "disabled"}, "action_enabled"),
        ({"target_valid": False}, "target_valid"),
        ({"eligible": False}, "eligibility"),
        ({"precondition_failures": ("threat_closed",)}, "preconditions"),
        ({"lab_mode": False}, "lab_mode"),
        ({"target_allowlisted": False}, "target_allowlisted"),
        ({"authorized": False}, "authorized"),
        ({"claimed": False}, "idempotency"),
        ({"approval": "rejected"}, "approval"),
        ({"approval": "expired"}, "approval"),
    ],
)
def test_each_closed_gate_alone_denies_and_mints_no_permit(
    change: dict[str, Any], gate: str
) -> None:
    report = evaluate(facts(**change))
    assert report.outcome == "deny"
    assert report.failed == (gate,)
    with pytest.raises(SafetyGateDeniedError) as denied:
        permit(**change)
    assert denied.value.gates == (gate,)


def test_dry_run_simulates_and_mints_no_permit() -> None:
    report = evaluate(facts(dry_run=True))
    assert (report.outcome, report.failed) == ("simulate", ("dry_run",))
    with pytest.raises(DryRunViolationError):
        permit(dry_run=True)


def test_a_missing_approval_waits_unless_something_else_denies() -> None:
    assert evaluate(facts(approval="missing")).outcome == "await_approval"
    report = evaluate(facts(approval="missing", lab_mode=False))
    assert report.outcome == "deny"  # nobody is asked to approve what could not run
    with pytest.raises(SafetyGateDeniedError):
        permit(approval="missing")


def test_a_hard_failure_wins_over_dry_run() -> None:
    assert evaluate(facts(dry_run=True, target_allowlisted=False)).outcome == "deny"


def test_the_default_configuration_fails_five_gates() -> None:
    report = evaluate(
        facts(
            purpose="admission",
            approval_mode="disabled",
            eligible=False,
            lab_mode=False,
            target_allowlisted=False,
            approval="missing",
            dry_run=True,
        )
    )
    assert report.outcome == "deny"
    assert set(report.failed) == {
        "action_enabled",
        "eligibility",
        "lab_mode",
        "target_allowlisted",
        "approval",
        "dry_run",
    }


def test_safe_actions_need_no_lab_gate() -> None:
    report = evaluate(
        facts(
            purpose="admission",
            impact="safe",
            lab_mode=False,
            target_allowlisted=False,
            dry_run=True,
            approval="not_required",
            eligible=False,
        )
    )
    assert report.outcome == "execute"
    assert set(report.passed) == {"action_enabled", "target_valid", "authorized"}
    assert evaluate(facts(purpose="admission", impact="safe", authorized=False)).outcome == "deny"


def test_a_rollback_passes_the_lab_gates_too() -> None:
    rollback = {"purpose": "rollback", "approval": "not_required", "eligible": False}
    assert evaluate(facts(**rollback)).outcome == "execute"  # eligibility is not rechecked
    for change in ({"lab_mode": False}, {"target_allowlisted": False}, {"authorized": False}):
        assert evaluate(facts(**rollback, **change)).outcome == "deny"
    assert evaluate(facts(**rollback, dry_run=True)).outcome == "simulate"
    with pytest.raises(IntegrityError, match="nothing to roll back"):
        evaluate(facts(purpose="rollback", impact="safe"))


@pytest.mark.parametrize(
    ("recorded", "configured", "impact", "governing"),
    [
        ("automatic", "automatic", "high", "automatic"),
        ("automatic", "human_required", "high", "human_required"),
        ("human_required", "automatic", "high", "human_required"),
        ("human_required", "human_required", "high", "human_required"),
        ("automatic", "disabled", "high", "disabled"),
        ("human_required", "disabled", "high", "disabled"),
        ("disabled", "automatic", "high", "disabled"),
        ("disabled", "human_required", "high", "disabled"),
        ("automatic", "automatic", "safe", "automatic"),
        ("human_required", "automatic", "safe", "automatic"),
        ("automatic", "disabled", "safe", "disabled"),
        ("disabled", "automatic", "safe", "disabled"),
    ],
)
def test_the_stricter_approval_mode_governs(
    recorded: str, configured: str, impact: str, governing: str
) -> None:
    """A tightened configuration applies at once; a loosened one removes nothing."""
    assert governing_approval_mode(recorded, configured, impact=impact) == governing  # type: ignore[arg-type]


def test_the_report_states_the_mode_it_applied() -> None:
    assert evaluate(facts(approval_mode="disabled")).approval_mode == "disabled"


def test_admission_never_mints_a_permit() -> None:
    report = evaluate(facts(purpose="admission"))
    assert report.outcome == "execute"
    with pytest.raises(IntegrityError, match="admission never mutates"):
        issue_permit(report, response_id=uuid4(), action="block", target=TARGET, execution_id="x")


def test_the_gate_order_ends_with_dry_run() -> None:
    assert GATES[-1] == "dry_run"


# ------------------------------------------------------------------------ permits


def test_a_permit_cannot_be_forged_or_changed() -> None:
    with pytest.raises(IntegrityError, match="issued by the safety gate only"):
        MutationPermit(
            object(),
            response_id=uuid4(),
            action="isolate",
            target_id="lab-host-01",
            execution_id="x",
            purpose="apply",
        )
    issued = permit()
    with pytest.raises(AttributeError):
        issued.target_id = "corp-host-77"


@pytest.mark.parametrize(
    "mismatch",
    [
        {"action": "block"},
        {"target_id": "corp-host-77"},
        {"execution_id": "adis-response-2"},
        {"purpose": "rollback"},
    ],
)
def test_a_permit_only_covers_what_it_names(mismatch: dict[str, str]) -> None:
    issued = permit()
    wanted = {
        "action": "isolate",
        "target_id": "lab-host-01",
        "execution_id": "adis-response-1",
        "purpose": "apply",
    }
    issued.require(**wanted)  # type: ignore[arg-type]
    with pytest.raises(IntegrityError, match="does not match its permit"):
        issued.require(**{**wanted, **mismatch})  # type: ignore[arg-type]


def test_external_notifications_never_leave_in_dry_run() -> None:
    assert external_delivery_allowed(dry_run=True) is False
    assert external_delivery_allowed(dry_run=False) is True


# --------------------------------------------------------------- static bypass checks


def _python_sources() -> list[Path]:
    return [
        path
        for folder in ("apps", "packages", "ml", "scripts")
        for path in (ROOT / folder).rglob("*.py")
    ]


def test_only_the_gate_refers_to_the_permit_token() -> None:
    offenders = [
        path.relative_to(ROOT).as_posix()
        for path in _python_sources()
        if "_GATE_TOKEN" in path.read_text(encoding="utf-8")
    ]
    assert offenders == ["packages/execution/safety.py"]


def test_only_the_engine_mutates_the_lab() -> None:
    """Lab mutations (``._lab.apply`` and ``._lab.remove``) have exactly two callers.

    The engine calls its gated lab effect, which is the only caller of the controller.
    """
    callers: set[str] = set()
    for path in _python_sources():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"apply", "remove"}
                and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "_lab"
            ):
                callers.add(path.relative_to(ROOT).as_posix())
    assert callers == {"apps/response_engine/engine.py", "apps/response_engine/effects.py"}


def test_issue_permit_is_only_called_by_the_engine() -> None:
    callers = {
        path.relative_to(ROOT).as_posix()
        for path in _python_sources()
        if "issue_permit(" in path.read_text(encoding="utf-8")
        and path.name not in {"safety.py", "__init__.py"}
    }
    assert callers == {"apps/response_engine/engine.py"}


FORBIDDEN_MODULES: Final = (
    "subprocess",
    "socket",
    "paramiko",
    "asyncssh",
    "docker",
    "httpx",
    "httpx2",
    "requests",
    "urllib.request",
    "aiokafka",
    "ml",
)


@pytest.mark.parametrize(
    "path",
    sorted(
        [
            *(ROOT / "apps" / "response_engine").glob("*.py"),
            *(ROOT / "packages" / "execution").glob("*.py"),
        ]
    ),
    ids=lambda path: f"{path.parent.name}/{path.name}",
)
def test_the_response_engine_has_no_remote_execution_capability(path: Path) -> None:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {"eval", "exec", "__import__"}, path.name
    assert not [
        module
        for module in imported
        for forbidden in FORBIDDEN_MODULES
        if module == forbidden or module.startswith(f"{forbidden}.")
    ]
    source = path.read_text(encoding="utf-8")
    assert "shell=True" not in source
    assert "os.system" not in source
