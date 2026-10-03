"""Policy-input sources, operator gates, immune settings and runtime safety."""

import ast
import math
from pathlib import Path
from typing import Any, Final

import numpy as np
import pytest
from pydantic import ValidationError

from packages.config import Environment, ImmuneSettings
from packages.fusion.contracts import contribution
from packages.fusion.engine import fuse
from packages.immune.context import (
    evidence_coverage,
    more_severe,
    telemetry_rates,
    threat_severity,
)
from packages.response import (
    CRITICALITY_LEVELS,
    DECISIONS,
    BaselinePolicyEngine,
    Decision,
    PolicyInput,
    ResponsePolicy,
    gate_violations,
)
from packages.threats.schemas import ThreatSeverity
from tests.unit.detection.samples import sample
from tests.unit.fusion.helpers import policy, results, version

ROOT: Final = Path(__file__).resolve().parents[3]


def fused(*, warmup: bool = False, **policy_changes: Any) -> Any:  # noqa: ANN401
    vector = sample(1)
    signals = {
        name: contribution(name, result, vector, expected_version=version(result))
        for name, result in results(vector, (0.5, 0.5, 0.5), warmup=warmup).items()
    }
    return fuse(vector, signals, policy(**policy_changes))


# -------------------------------------------------------------------------- confidence


def test_full_evidence_has_full_coverage() -> None:
    assert evidence_coverage(fused()) == 1.0


def test_a_missing_detector_lowers_coverage_by_its_weight() -> None:
    result = fused(warmup=True)
    weights = result.policy.weights

    assert result.missing_detectors == ("statistical",)
    assert evidence_coverage(result) == pytest.approx(
        (weights["isolation_forest"] + weights["autoencoder"]) / math.fsum(weights.values())
    )


# ---------------------------------------------------------------------------- severity


@pytest.mark.parametrize(
    ("score", "severity"),
    [
        (0.0, "info"),
        (0.29, "info"),
        (0.3, "low"),
        (0.5, "medium"),
        (0.7, "high"),
        (0.8, "critical"),
        (0.9, "critical"),
        (1.0, "critical"),
    ],
)
def test_threat_severity_follows_the_rule_policy_bands(score: float, severity: str) -> None:
    assert threat_severity(score, ResponsePolicy()) == ThreatSeverity(severity)


def test_severity_bands_follow_the_configuration() -> None:
    eager = ResponsePolicy(
        monitor_score=0.1, alert_score=0.2, rate_limit_score=0.3, block_score=0.4, isolate_score=0.5
    )

    assert threat_severity(0.35, eager) == ThreatSeverity.HIGH


def test_the_more_severe_severity_wins() -> None:
    assert more_severe(ThreatSeverity.LOW, ThreatSeverity.HIGH) == ThreatSeverity.HIGH
    assert more_severe(ThreatSeverity.CRITICAL, ThreatSeverity.INFO) == ThreatSeverity.CRITICAL


# ------------------------------------------------------------------------------- rates


def test_telemetry_rates_are_per_minute() -> None:
    assert telemetry_rates(
        {"failed_logins_5m": 50.0, "connection_count_5m": 1000.0, "event_rate": 12.5}
    ) == (10.0, 200.0, 12.5)


@pytest.mark.parametrize(
    "features",
    [
        {"connection_count_5m": 1.0, "event_rate": 1.0},
        {"failed_logins_5m": -1.0, "connection_count_5m": 1.0, "event_rate": 1.0},
        {"failed_logins_5m": 1.0, "connection_count_5m": math.nan, "event_rate": 1.0},
        {"failed_logins_5m": 1.0, "connection_count_5m": 1.0, "event_rate": None},
    ],
)
def test_invalid_telemetry_is_refused(features: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="telemetry"):
        telemetry_rates(features)


# ------------------------------------------------------------------------------ gates


def inputs(**changes: Any) -> PolicyInput:  # noqa: ANN401
    fields: dict[str, Any] = {
        "anomaly_score": 0.9,
        "confidence": 0.9,
        "known_threat": False,
        "asset_criticality": "medium",
        "recent_alert_count": 0,
    }
    fields.update(changes)
    return PolicyInput(**fields)


@pytest.mark.parametrize(
    "rule_policy",
    [
        ResponsePolicy(),
        ResponsePolicy(
            honeypot_enabled=True,
            honeypot_max_criticality="medium",
            isolate_max_criticality="critical",
            escalate_min_criticality="medium",
            repeat_alert_count=2,
            isolate_min_recent_alerts=3,
        ),
    ],
    ids=["default", "permissive"],
)
def test_the_rule_policy_never_violates_its_own_gates(rule_policy: ResponsePolicy) -> None:
    """Property check over 20,000 random inputs: the gates restate the rules' own limits."""
    engine = BaselinePolicyEngine(rule_policy)
    rng = np.random.default_rng(3)
    for _ in range(20_000):
        state = inputs(
            anomaly_score=float(rng.random()),
            confidence=float(rng.random()),
            known_threat=bool(rng.random() < 0.3),
            asset_criticality=CRITICALITY_LEVELS[int(rng.integers(4))],
            recent_alert_count=int(rng.integers(0, 10)),
        )
        decision = engine.recommend(state).decision
        assert gate_violations(decision, state, rule_policy) == (), (decision, state)


@pytest.mark.parametrize(
    ("decision", "changes", "expected"),
    [
        ("rate_limit", {"confidence": 0.49}, ("CONTAINMENT_CONFIDENCE_NOT_MET",)),
        ("block", {"confidence": 0.69}, ("BLOCK_CONFIDENCE_NOT_MET",)),
        (
            "isolate",
            {"confidence": 0.84, "known_threat": True},
            ("ISOLATION_CONFIDENCE_NOT_MET",),
        ),
        ("isolate", {"confidence": 0.9}, ("ISOLATION_NOT_CORROBORATED",)),
        (
            "isolate",
            {"known_threat": True, "asset_criticality": "critical"},
            ("ISOLATION_ASSET_TOO_CRITICAL",),
        ),
        (
            "deploy_honeypot",
            {"asset_criticality": "low"},
            ("HONEYPOT_NOT_ENABLED",),
        ),
        (
            "deploy_honeypot",
            {},
            ("HONEYPOT_NOT_ENABLED", "HONEYPOT_ASSET_TOO_CRITICAL"),
        ),
        ("isolate", {"recent_alert_count": 5}, ()),
        ("alert", {"confidence": 0.0}, ()),
        ("monitor", {"confidence": 0.0}, ()),
    ],
)
def test_each_gate(decision: Decision, changes: dict[str, Any], expected: tuple[str, ...]) -> None:
    assert gate_violations(decision, inputs(**changes), ResponsePolicy()) == expected


def test_decisions_beyond_the_rule_policy_are_flagged() -> None:
    state = inputs(confidence=1.0, recent_alert_count=10, known_threat=True)

    assert gate_violations("isolate", state, ResponsePolicy(), rule_decision="block") == (
        "MORE_DISRUPTIVE_THAN_RULE_POLICY",
    )
    assert gate_violations("alert", state, ResponsePolicy(), rule_decision="block") == ()
    assert all(
        "MORE_DISRUPTIVE_THAN_RULE_POLICY"
        not in gate_violations(action, state, ResponsePolicy(), rule_decision=action)
        for action in DECISIONS
    )


# ---------------------------------------------------------------------------- settings


def immune(**changes: Any) -> ImmuneSettings:  # noqa: ANN401
    return ImmuneSettings.model_validate({"app_env": Environment.TEST, **changes})


def test_asset_criticality_sources() -> None:
    settings = immune(immune_asset_criticality={"db-01": "critical"})

    assert settings.asset_criticality_of("db-01") == ("critical", "configured_host")
    assert settings.asset_criticality_of("web") == ("medium", "configured_default")
    assert immune(immune_default_asset_criticality="high").asset_criticality_of("web") == (
        "high",
        "configured_default",
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"immune_asset_criticality": {"db-01": "extreme"}},
        {"immune_asset_criticality": {"bad host": "low"}},
        {"immune_threat_min_score": True},
        {"immune_threat_min_score": 0.0},
        {"immune_threat_type": "Not Valid"},
        {"immune_max_transient_attempts": 0},
    ],
)
def test_invalid_immune_settings_are_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        immune(**changes)


def test_the_dqn_is_off_by_default() -> None:
    assert immune().immune_dqn_enabled is False


# ----------------------------------------------------------------------------- safety


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


RUNTIME: Final = [
    *sorted((ROOT / "packages" / "immune").glob("*.py")),
    *sorted((ROOT / "packages" / "immune_memory").glob("*.py")),  # ADIS-P45-007
    *(
        ROOT / "apps" / "immune_engine" / name
        for name in (
            "processor.py",
            "pipeline.py",
            "service.py",
            "metrics.py",
            "settings.py",
            "memory.py",
            "learning.py",
        )
    ),
]


@pytest.mark.parametrize("path", RUNTIME, ids=lambda path: f"{path.parent.name}/{path.name}")
def test_the_runtime_imports_nothing_that_can_act(path: Path) -> None:
    forbidden = ("subprocess", "socket", "httpx", "httpx2", "apps.response_engine", "ml")
    assert not any(
        module == root or module.startswith(f"{root}.")
        for module in _imports(path)
        for root in forbidden
    )


def test_nothing_in_apps_activates_a_model_or_executes() -> None:
    for path in (ROOT / "apps").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        assert "activate_version" not in attributes, path
