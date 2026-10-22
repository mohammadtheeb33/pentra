"""The policy only recommends: no side-effecting imports, strict inputs, honest outputs."""

import ast
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Final

import pytest
from pydantic import ValidationError

from packages.response import (
    DISRUPTIVE_DECISIONS,
    BaselinePolicyEngine,
    PolicyInput,
    Recommendation,
    ResponsePolicyEngine,
    recommend,
)
from tests.unit.response.helpers import DEFAULT, decide, inputs

PACKAGE: Final = Path(__file__).resolve().parents[3] / "packages" / "response"
ALLOWED_IMPORTS: Final = frozenset(
    {
        "collections",
        "hashlib",
        "itertools",
        "json",
        "math",
        "packages.config",
        # Pure level types and thresholds (no I/O); the import-time test below proves
        # it loads no client.
        "packages.fusion.levels",
        "packages.response",
        "pydantic",
        "typing",
        "uuid",
    }
)
# Clients and project I/O packages must not even be loaded. (``subprocess`` is loaded by
# the standard library's asyncio through pydantic-settings; that the policy code itself
# never imports it is what the AST test above guarantees.)
ACTING_MODULES: Final = (
    "aiokafka",
    "sqlalchemy",
    "asyncpg",
    "redis",
    "httpx",
    "httpx2",
    "apps",
    "packages.kafka",
    "packages.database",
    "packages.redis",
    "packages.model_registry",
)


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


@pytest.mark.parametrize("path", sorted(PACKAGE.glob("*.py")), ids=lambda path: path.name)
def test_the_policy_package_imports_nothing_that_could_act(path: Path) -> None:
    for module in _imports(path):
        assert any(
            module == allowed or module.startswith(f"{allowed}.") for allowed in ALLOWED_IMPORTS
        ), f"{path.name} imports {module}"


def test_importing_the_policy_loads_no_client_or_executor() -> None:
    probe = (
        "import json, sys; import packages.response; "
        "print(json.dumps(sorted(m for m in sys.modules)))"
    )
    loaded = json.loads(
        subprocess.run(  # noqa: S603 - fixed arguments, this interpreter
            [sys.executable, "-c", probe],
            check=True,
            capture_output=True,
            text=True,
            cwd=PACKAGE.parents[1],
        ).stdout
    )
    acting = [
        name
        for name in loaded
        if name.split(".")[0] in ACTING_MODULES
        or any(name == module or name.startswith(f"{module}.") for module in ACTING_MODULES)
    ]
    assert acting == []


def test_the_engine_exposes_recommendation_only() -> None:
    engine: ResponsePolicyEngine = BaselinePolicyEngine(DEFAULT)
    public = {name for name in dir(engine) if not name.startswith("_")}
    assert public == {"from_settings", "policy", "policy_version", "recommend"}


@pytest.mark.parametrize(
    ("score", "known", "alerts"), [(0.95, True, 0), (0.85, False, 0), (0.75, True, 0)]
)
def test_disruptive_decisions_are_marked_and_only_recommended(
    score: float, known: bool, alerts: int
) -> None:
    result = decide(DEFAULT, score, known_threat=known, recent_alert_count=alerts)
    assert result.decision in DISRUPTIVE_DECISIONS
    assert result.disruptive is True
    assert result.execution == "recommendation_only"


def test_a_recommendation_cannot_claim_execution_or_hide_disruption() -> None:
    valid = decide(DEFAULT, 0.95, known_threat=True).model_dump()
    with pytest.raises(ValidationError):
        Recommendation.model_validate({**valid, "execution": "executed"})
    with pytest.raises(ValidationError, match="disruptive"):
        Recommendation.model_validate({**valid, "disruptive": False})
    with pytest.raises(ValidationError, match="repeat"):
        Recommendation.model_validate(
            {**valid, "reason_codes": ("SCORE_IN_ISOLATE_BAND", "SCORE_IN_ISOLATE_BAND")}
        )
    with pytest.raises(ValidationError):
        Recommendation.model_validate({**valid, "reason_codes": ()})
    with pytest.raises(ValidationError):
        Recommendation.model_validate({**valid, "reason_codes": ("FREE_TEXT",)})


def test_recommendations_round_trip_and_are_deterministic() -> None:
    first = decide(DEFAULT, 0.95, known_threat=True, recent_alert_count=7)
    assert Recommendation.model_validate_json(first.model_dump_json()) == first
    assert decide(DEFAULT, 0.95, known_threat=True, recent_alert_count=7) == first
    assert recommend(first.inputs, DEFAULT) == first


# --------------------------------------------------------------------------------- inputs


@pytest.mark.parametrize(
    "change",
    [
        {"anomaly_score": float("nan")},
        {"anomaly_score": float("inf")},
        {"anomaly_score": -0.01},
        {"anomaly_score": 1.0000001},
        {"anomaly_score": True},
        {"anomaly_score": "0.9"},
        {"anomaly_score": None},
        {"confidence": float("nan")},
        {"confidence": -1e-9},
        {"confidence": 1.01},
        {"confidence": False},
        {"known_threat": 1},
        {"known_threat": "true"},
        {"asset_criticality": "severe"},
        {"asset_criticality": "HIGH"},
        {"asset_criticality": 3},
        {"recent_alert_count": -1},
        {"recent_alert_count": 1.0},
        {"recent_alert_count": True},
        {"recent_alert_count": 1_000_001},
        {"extra": "field"},
    ],
)
def test_invalid_inputs_are_rejected_not_guessed(change: dict[str, Any]) -> None:
    valid = inputs(0.5).model_dump()
    with pytest.raises(ValidationError):
        PolicyInput.model_validate({**valid, **change})


OPTIONAL_INPUTS = frozenset({"memory", "detection_level"})
DECISION_INPUTS = [name for name in PolicyInput.model_fields if name not in OPTIONAL_INPUTS]


def test_memory_and_level_are_the_only_optional_inputs() -> None:
    """``None`` means not consulted (memory) or an anomaly without a level (v1/v2 fusion)."""
    assert set(PolicyInput.model_fields) - set(DECISION_INPUTS) == OPTIONAL_INPUTS


@pytest.mark.parametrize("missing", DECISION_INPUTS)
def test_every_input_is_required(missing: str) -> None:
    values = inputs(0.5).model_dump()
    del values[missing]
    with pytest.raises(ValidationError):
        PolicyInput.model_validate(values)


def test_absent_memory_means_not_consulted_and_hides_nothing() -> None:
    """Omitting memory (pre-Phase-5 inputs) is an explicit None: no default reaches a decision.

    Recognition always travels in the required ``known_threat``: an input whose memory
    recognized the threat but whose ``known_threat`` is false is refused.
    """
    values = inputs(0.5).model_dump()
    del values["memory"]
    assert PolicyInput.model_validate(values) == inputs(0.5)
    with pytest.raises(ValidationError):
        PolicyInput.model_validate(
            {**values, "memory": {"recognized": True, "false_positive_history": False}}
        )
    with pytest.raises(ValidationError):
        PolicyInput.model_validate(
            {
                **values,
                "known_threat": True,
                "memory": {"recognized": True, "false_positive_history": True},
            }
        )


def test_unvalidated_inputs_are_revalidated_before_deciding() -> None:
    forged = PolicyInput.model_construct(
        anomaly_score=float("nan"),
        confidence=1.0,
        known_threat=False,
        asset_criticality="low",
        recent_alert_count=0,
    )
    with pytest.raises(ValidationError):
        BaselinePolicyEngine(DEFAULT).recommend(forged)
    with pytest.raises(ValidationError):
        recommend(forged, DEFAULT)


def test_inputs_are_immutable_and_errors_hide_values() -> None:
    given = inputs(0.5)
    with pytest.raises(ValidationError):
        given.anomaly_score = 0.9  # type: ignore[misc]
    with pytest.raises(ValidationError) as error:
        PolicyInput.model_validate({**given.model_dump(), "asset_criticality": "secret-host-42"})
    assert "secret-host-42" not in str(error.value)
