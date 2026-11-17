"""``weighted-mean-v7``: the ``v6`` decision, then corroboration and accumulated risk (2.21)."""

from collections.abc import Mapping
from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from packages.config import Environment, FusionSettings
from packages.fusion.contracts import FusionResult
from packages.fusion.corroboration import Window, resolve
from packages.fusion.engine import fuse_network
from packages.fusion.network import OperatingPoint
from packages.fusion.policy import FusionPolicy
from packages.immune.intake import parse_final_anomaly
from packages.kafka import serialize_envelope
from tests.unit.fusion.test_network_decision import FLOOD, context, v6
from tests.unit.fusion.test_novelty import host, inputs

DEMOTED = OperatingPoint(scale=0.0, demoted_rules=("CONNECTION_FLOOD",))


def v7(**changes: object) -> FusionPolicy:
    settings = FusionSettings.model_validate(
        {"app_env": Environment.TEST, "fusion_algorithm": "weighted-mean-v7", **changes}
    )
    return FusionPolicy.from_settings(settings)


def decide(
    values: Mapping[str, int | float] | None = None,
    previous: tuple[Window, ...] = (),
    **changes: Any,  # noqa: ANN401 - test overrides
) -> FusionResult:
    vector = host(**dict(values or {}))
    return fuse_network(vector, inputs(vector), v7(), context=context(previous=previous, **changes))


def _before(result: FusionResult, levels: dict[str, str], hours: int) -> tuple[Window, ...]:
    at = host().window_end
    return tuple(
        Window(at - timedelta(hours=h), dict(levels), dict.fromkeys(levels, 1.0))  # type: ignore[arg-type]
        for h in range(hours, 0, -1)
    )


def test_v7_is_its_own_version_and_v6_is_unchanged() -> None:
    assert v7().version != v6().version
    assert v7().corroboration is not None
    assert v6().corroboration is None
    assert "corroboration" not in v6().model_dump(exclude_none=True)
    with pytest.raises(ValidationError):
        FusionSettings.model_validate(
            {"app_env": Environment.TEST, "fusion_corroboration_k": 6, "fusion_corroboration_n": 5}
        )


def test_the_published_level_follows_the_shared_rule() -> None:
    result = decide(FLOOD)
    evidence, decision = result.corroboration, result.decision
    assert evidence is not None
    assert decision is not None
    assert evidence.window_level == decision.full_level  # enforcing: the v6 full level
    settings = v7().corroboration
    assert settings is not None
    assert (evidence.level, evidence.reasons) == resolve(
        evidence.window_level,
        evidence.current.levels,
        evidence.prior_hits,
        evidence.risk,
        settings.policy(0.0),
        validated_high=evidence.validated_high,
        validated_critical=evidence.validated_critical,
    )
    assert result.detection_level == decision.detected_severity == evidence.level


def test_a_lone_class_is_held_back_until_it_repeats() -> None:
    """The flood's rule demoted by calibration: novelty alone reaches critical, unsupported."""
    lone = decide(FLOOD, operating_point=DEMOTED)
    evidence = lone.corroboration
    assert evidence is not None
    assert evidence.current.levels == {"anomaly": "low", "novelty": "critical"}
    assert (evidence.validated_high, evidence.validated_critical) == (False, False)
    assert evidence.window_level == "critical"
    assert (lone.detection_level, evidence.reasons) == ("low", ("UNCORROBORATED",))
    assert lone.decision is not None
    assert lone.decision.full_level == "critical"  # the window's own level is kept as evidence
    repeated = decide(
        FLOOD, _before(lone, dict(evidence.current.levels), 2), operating_point=DEMOTED
    )
    assert repeated.corroboration is not None
    assert repeated.corroboration.prior_hits == {"novelty": 2}  # with this one: 3 of 5
    assert (repeated.detection_level, repeated.corroboration.reasons) == ("critical", ())


def test_a_rule_the_calibration_kept_is_never_held_back() -> None:
    flood = decide(FLOOD)
    assert flood.corroboration is not None
    assert flood.corroboration.validated_high  # the flood rule at high supports novelty
    assert flood.detection_level == flood.corroboration.window_level == "critical"


def test_weak_evidence_that_keeps_coming_raises_a_quiet_window() -> None:
    quiet = decide()
    assert quiet.corroboration is not None
    assert quiet.detection_level in ("none", "low")
    steady = _before(quiet, {"anomaly": "low", "novelty": "low", "scan_sweep": "low"}, 5)
    raised = decide(previous=steady)
    assert raised.corroboration is not None
    assert raised.corroboration.risk >= 3.0
    assert raised.detection_level == "medium"
    assert "RISK_ACCUMULATED" in raised.corroboration.reasons
    assert raised.corroboration.previous_windows == 5


def test_windows_older_than_a_day_or_not_earlier_are_ignored() -> None:
    at = host().window_end
    stale = Window(at - timedelta(days=1, hours=1), {"anomaly": "high"}, {"anomaly": 1.0})
    future = Window(at + timedelta(minutes=1), {"anomaly": "high"}, {"anomaly": 1.0})
    result = decide(previous=(stale, future))
    assert result.corroboration is not None
    assert result.corroboration.previous_windows == 1  # the stale one is read, adds no risk
    assert "RISK_ACCUMULATED" not in result.corroboration.reasons


@pytest.mark.parametrize(
    "tamper",
    [
        {"level": "critical"},
        {"risk": 50.0},
        {"window_level": "none"},
        {"reasons": []},
        {"validated_high": True},
    ],
)
def test_tampered_corroboration_evidence_is_refused(tamper: dict[str, Any]) -> None:
    result = decide(FLOOD, operating_point=DEMOTED)  # published low: every field matters
    forged = result.evidence()
    forged["corroboration"] = {**forged["corroboration"], **tamper}
    with pytest.raises(ValidationError):
        FusionResult.model_validate(forged)


def test_v7_results_round_trip_and_pass_phase_3_intake() -> None:
    result = decide(FLOOD)
    assert FusionResult.model_validate(result.evidence()) == result
    envelope = result.to_envelope(producer="test", trace_id="a" * 32)
    assert envelope.event_version == 3
    assert parse_final_anomaly(serialize_envelope(envelope)).result == result
    v6_payload = fuse_network(host(**FLOOD), inputs(host(**FLOOD)), v6(), context=context())
    assert "corroboration" not in v6_payload.evidence()
