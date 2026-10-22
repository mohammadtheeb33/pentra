"""The policy snapshot and its ``RESPONSE_POLICY_*`` configuration: validation and identity."""

from itertools import pairwise
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from packages.config import ConfigurationError, ResponsePolicySettings, load_settings
from packages.fusion.levels import LevelThresholds
from packages.response import BaselinePolicyEngine, ResponsePolicy
from tests.unit.response.helpers import CUSTOM, DEFAULT, LEVELLED

SCORE_FIELDS = ("monitor_score", "alert_score", "rate_limit_score", "block_score", "isolate_score")
CONFIDENCE_GATES = (
    "containment_min_confidence",
    "block_min_confidence",
    "isolate_min_confidence",
)
PINNED_DEFAULT_VERSION = "v1:020427bb5b8d4d04fd88f9a0bb9661d8b5d738b115e7289b25f523c31fd32231"


@pytest.fixture
def clean_environment(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No ``RESPONSE_POLICY_*`` variable and no ``.env`` file."""
    for name in ResponsePolicySettings.model_fields:
        monkeypatch.delenv(name.upper(), raising=False)
    monkeypatch.chdir(tmp_path)


# ------------------------------------------------------------------------------ identity


def test_the_default_policy_version_is_pinned() -> None:
    """Any change to default behavior must be deliberate: it changes this identity."""
    assert DEFAULT.version == PINNED_DEFAULT_VERSION
    assert DEFAULT.algorithm == "baseline-rules-v1"


@pytest.mark.parametrize(
    "change",
    [
        {"revision": "v2"},
        {"monitor_score": 0.31},
        {"alert_score": 0.51},
        {"rate_limit_score": 0.71},
        {"block_score": 0.81},
        {"isolate_score": 0.91},
        {"containment_min_confidence": 0.51},
        {"block_min_confidence": 0.71},
        {"isolate_min_confidence": 0.86},
        {"repeat_alert_count": 4},
        {"isolate_min_recent_alerts": 6},
        {"escalate_min_criticality": "critical"},
        {"isolate_max_criticality": "critical"},
        {"honeypot_enabled": True},
        {"honeypot_max_criticality": "medium"},
        {"honeypot_min_confidence": 0.71},
    ],
)
def test_every_behavioral_value_changes_the_version(change: dict[str, Any]) -> None:
    changed = ResponsePolicy.model_validate({**DEFAULT.model_dump(), **change})
    assert changed.version != DEFAULT.version
    assert changed.version.startswith(f"{changed.revision}:")


def test_the_engine_reports_its_policy_version() -> None:
    engine = BaselinePolicyEngine(CUSTOM)
    assert engine.policy_version == CUSTOM.version
    assert engine.policy == CUSTOM


# ------------------------------------------------------------------------------ validation


@pytest.mark.parametrize(("lower", "upper"), list(pairwise(SCORE_FIELDS)))
@pytest.mark.parametrize("relation", ["equal", "reversed"])
def test_score_thresholds_must_strictly_increase(lower: str, upper: str, relation: str) -> None:
    values = DEFAULT.model_dump()
    values[upper] = values[lower] if relation == "equal" else values[lower] - 0.01
    with pytest.raises(ValidationError, match="strictly increase"):
        ResponsePolicy.model_validate(values)


@pytest.mark.parametrize(("lower", "upper"), list(pairwise(CONFIDENCE_GATES)))
def test_confidence_gates_must_not_decrease(lower: str, upper: str) -> None:
    values = DEFAULT.model_dump()
    values[upper] = values[lower] - 0.01
    with pytest.raises(ValidationError, match="must not decrease"):
        ResponsePolicy.model_validate(values)


def test_equal_confidence_gates_are_allowed() -> None:
    policy = ResponsePolicy(
        containment_min_confidence=0.8, block_min_confidence=0.8, isolate_min_confidence=0.8
    )
    assert policy.containment_min_confidence == policy.isolate_min_confidence


@pytest.mark.parametrize(
    "change",
    [
        {"monitor_score": 0.0},  # a threshold of 0 would act on everything
        {"isolate_score": 1.01},
        {"alert_score": float("nan")},
        {"block_score": float("inf")},
        {"monitor_score": True},
        {"alert_score": "0.5"},
        {"containment_min_confidence": -0.01},
        {"isolate_min_confidence": 1.01},
        {"block_min_confidence": float("nan")},
        {"honeypot_min_confidence": None},
        {"repeat_alert_count": 0},
        {"isolate_min_recent_alerts": 0},
        {"repeat_alert_count": 2.0},
        {"repeat_alert_count": True},
        {"escalate_min_criticality": "extreme"},
        {"isolate_max_criticality": "LOW"},
        {"honeypot_enabled": "yes"},
        {"revision": ""},
        {"revision": "has space"},
        {"algorithm": "dqn-v1"},
        {"unexpected": 1},
    ],
)
def test_invalid_policies_are_rejected(change: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ResponsePolicy.model_validate({**DEFAULT.model_dump(), **change})


def test_a_policy_is_immutable() -> None:
    with pytest.raises(ValidationError):
        DEFAULT.alert_score = 0.1  # type: ignore[misc]


# -------------------------------------------------------------------------- configuration


def test_settings_default_to_one_action_per_detection_level(clean_environment: None) -> None:
    """Services run ``baseline-rules-v2`` with the specification's base level starts."""
    settings = load_settings(ResponsePolicySettings)
    policy = ResponsePolicy.from_settings(settings)
    assert policy == LEVELLED
    assert policy.levels == LevelThresholds(low=0.3, medium=0.5, high=0.7, critical=0.9)
    assert policy.model_copy(update={"algorithm": "baseline-rules-v1", "levels": None}) == DEFAULT


def test_v1_settings_are_the_pinned_v1_policy(
    clean_environment: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RESPONSE_POLICY_ALGORITHM", "baseline-rules-v1")
    settings = load_settings(ResponsePolicySettings)
    assert ResponsePolicy.from_settings(settings) == DEFAULT
    assert BaselinePolicyEngine.from_settings(settings).policy_version == PINNED_DEFAULT_VERSION


def test_only_v2_carries_level_starts() -> None:
    with pytest.raises(ValidationError):
        ResponsePolicy(algorithm="baseline-rules-v2")
    with pytest.raises(ValidationError):
        DEFAULT.model_validate({**DEFAULT.model_dump(), "levels": LEVELLED.levels})


def test_every_threshold_comes_from_the_environment(
    clean_environment: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    for field, value in CUSTOM.model_dump(mode="json").items():
        if field != "levels":
            monkeypatch.setenv(f"RESPONSE_POLICY_{field.upper()}", str(value).lower())

    policy = ResponsePolicy.from_settings(load_settings(ResponsePolicySettings))

    assert policy == CUSTOM


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("RESPONSE_POLICY_ALERT_SCORE", "0.3"),  # equal to monitor
        ("RESPONSE_POLICY_BLOCK_SCORE", "0.65"),  # below rate_limit
        ("RESPONSE_POLICY_ISOLATE_SCORE", "1.5"),
        ("RESPONSE_POLICY_MONITOR_SCORE", "0"),
        ("RESPONSE_POLICY_MONITOR_SCORE", "nan"),
        ("RESPONSE_POLICY_BLOCK_MIN_CONFIDENCE", "0.4"),  # below containment
        ("RESPONSE_POLICY_ISOLATE_MIN_CONFIDENCE", "0.6"),  # below block
        ("RESPONSE_POLICY_REPEAT_ALERT_COUNT", "0"),
        ("RESPONSE_POLICY_ISOLATE_MAX_CRITICALITY", "severe"),
        ("RESPONSE_POLICY_HONEYPOT_ENABLED", "maybe"),
    ],
)
def test_invalid_configuration_fails_at_start_up(
    clean_environment: None, monkeypatch: pytest.MonkeyPatch, variable: str, value: str
) -> None:
    monkeypatch.setenv(variable, value)
    with pytest.raises(ConfigurationError):
        load_settings(ResponsePolicySettings)


def test_boolean_thresholds_are_refused_by_the_settings() -> None:
    with pytest.raises(ValidationError, match="numeric, not boolean"):
        ResponsePolicySettings(_env_file=None, response_policy_alert_score=True)
