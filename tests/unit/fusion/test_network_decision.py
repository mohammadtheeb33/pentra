"""Fusion ``weighted-mean-v6``: modes, both paths, surge and eligibility (Step 2.11).

Every rule is checked twice: the engine produces it, and the stored evidence re-validates
(a tampered decision is refused), because Phase 3 and Phase 4 re-read results.
"""

from collections.abc import Mapping
from typing import Any
from uuid import uuid4

import pytest
from pydantic import ValidationError

from packages.config import Environment, FusionSettings
from packages.fusion.contracts import FusionResult
from packages.fusion.engine import fuse_network
from packages.fusion.network import DecisionContext, OperatingPoint
from packages.fusion.policy import FusionPolicy
from packages.immune.intake import parse_final_anomaly
from packages.kafka import serialize_envelope
from tests.unit.fusion.test_novelty import baseline, host, inputs

LEARNED = baseline()
NETWORK, BUNDLE, CALIBRATION = uuid4(), uuid4(), uuid4()
POINT = OperatingPoint(scale=0.0)


def v6(**changes: object) -> FusionPolicy:
    settings = FusionSettings.model_validate(
        {"app_env": Environment.TEST, "fusion_algorithm": "weighted-mean-v6", **changes}
    )
    return FusionPolicy.from_settings(settings)


def context(**changes: Any) -> DecisionContext:  # noqa: ANN401 - test overrides
    values: dict[str, Any] = {
        "network_id": NETWORK,
        "requested_mode": "enforcing",
        "bundle_id": BUNDLE,
        "calibration_id": CALIBRATION,
        "operating_point": POINT,
        "critical_verified": True,
        "novelty_baseline": LEARNED,
    }
    return DecisionContext(**(values | changes))


def decide(vector_values: Mapping[str, int | float] | None = None, **changes: Any) -> FusionResult:  # noqa: ANN401
    vector = host(**dict(vector_values or {}))
    return fuse_network(vector, inputs(vector), v6(), context=context(**changes))


FLOOD = {"connection_count_1m": 5_000, "connection_count_5m": 20_000}


def test_v6_is_its_own_version_and_keeps_earlier_ones() -> None:
    assert (
        v6().version
        != FusionPolicy.from_settings(
            FusionSettings.model_validate({"app_env": Environment.TEST})
        ).version
    )
    assert v6().network is not None
    with pytest.raises(ValidationError):  # a v6 policy never pins one baseline
        FusionSettings.model_validate(
            {
                "app_env": Environment.TEST,
                "fusion_algorithm": "weighted-mean-v6",
                "fusion_novelty_baseline_path": "b.json",
                "fusion_novelty_baseline_sha256": LEARNED.sha256,
            }
        )


def test_enforcing_publishes_the_full_score_including_novelty() -> None:
    result = decide(FLOOD)
    assert result.decision is not None
    assert result.novelty is not None
    assert result.novelty.score > 0
    assert result.final_anomaly_score == result.decision.full_score
    assert result.detection_level == result.decision.full_level == result.decision.detected_severity
    assert result.decision.automated_response_eligibility == "eligible"
    assert result.event_version == 3


def test_shadow_publishes_the_model_free_level_and_keeps_the_full_one() -> None:
    result = decide(FLOOD, requested_mode="shadow")
    assert result.decision is not None
    assert result.decision.mode == "shadow"
    assert result.final_anomaly_score == result.decision.model_free_score
    assert result.detection_level == result.decision.model_free_level
    assert result.decision.full_score >= result.decision.model_free_score
    assert result.decision.eligibility_reasons == ("NOT_ENFORCING",)


def test_learning_models_abstain_and_nothing_fails_without_detectors() -> None:
    result = decide(requested_mode="learning", bundle_id=None, operating_point=None)
    assert result.decision is not None
    assert result.decision.mode == "learning"
    assert result.detector_results["isolation_forest"].missing_reason == "network_learning"
    assert result.detector_results["autoencoder"].missing_reason == "network_learning"
    assert result.novelty is None


def test_enforcing_without_calibration_or_bundle_decides_as_shadow_or_learning() -> None:
    uncalibrated = decide(FLOOD, operating_point=None, calibration_id=None)
    assert uncalibrated.decision is not None
    assert uncalibrated.decision.mode == "shadow"
    assert uncalibrated.decision.mode_reasons == ("BUNDLE_UNCALIBRATED",)
    bundleless = decide(bundle_id=None)
    assert bundleless.decision is not None
    assert (bundleless.decision.mode, bundleless.decision.mode_reasons) == (
        "learning",
        ("NO_BUNDLE",),
    )


def test_critical_is_published_as_critical_but_restricted_until_verified() -> None:
    result = decide(FLOOD, critical_verified=False)
    assert result.decision is not None
    if result.detection_level == "critical":
        assert result.decision.detected_severity == "critical"
        assert "CRITICAL_CALIBRATION_UNVERIFIED" in result.decision.eligibility_reasons
        assert result.decision.automated_response_eligibility == "restricted"
    required = fuse_network(
        host(**FLOOD),
        inputs(host(**FLOOD)),
        v6(fusion_critical_gate="required"),
        context=context(critical_verified=False),
    )
    assert required.decision is not None
    assert required.decision.mode_reasons == ("CRITICAL_GATE_REQUIRED",)


def test_an_incomplete_vector_abstains_every_detector_and_reports_surge() -> None:
    result = decide(
        FLOOD,
        state_complete=False,
        ingest={"events": 6_000, "connections": 6_000, "connection_bytes": 0, "failed_logins": 0},
    )
    assert result.decision is not None
    assert all(
        item.missing_reason == "feature_state_incomplete"
        for item in result.detector_results.values()
    )
    assert result.novelty is None
    assert result.decision.surge_score is not None
    assert 0 < result.decision.surge_score < 0.5  # capped below medium
    assert "SURGE_SIGNAL" in result.reason_codes
    assert "FEATURE_STATE_INCOMPLETE" in result.decision.eligibility_reasons
    assert result.decision.automated_response_eligibility == "restricted"


def test_the_operating_point_lowers_s_and_raises_novelty_thresholds() -> None:
    loose = decide(FLOOD)
    strict = decide(FLOOD, operating_point=OperatingPoint(scale=1.0))
    assert strict.decision is not None
    assert loose.decision is not None
    assert strict.decision.shifted_anomaly <= loose.decision.shifted_anomaly
    assert strict.novelty is not None
    assert loose.novelty is not None
    assert strict.novelty.score <= loose.novelty.score


def test_a_demoted_danger_rule_no_longer_raises_the_level() -> None:
    scan = {"unique_destination_ports_5m": 900}
    normal = decide(scan)
    assert normal.danger is not None
    fired = {item.signal for item in normal.danger.signals}
    assert fired, "the scan must fire a danger rule for this test to mean anything"
    demoted = decide(scan, operating_point=OperatingPoint(scale=0.0, demoted_rules=tuple(fired)))
    assert demoted.danger is not None
    assert demoted.danger.score == 0


@pytest.mark.parametrize(
    "tamper",
    [
        {"detected_severity": "none"},
        {"automated_response_eligibility": "eligible", "eligibility_reasons": ()},
        {"mode": "enforcing"},
        {"full_score": 0.0},
    ],
)
def test_a_tampered_decision_is_refused(tamper: dict[str, Any]) -> None:
    result = decide(FLOOD, requested_mode="shadow")
    assert result.decision is not None
    forged = result.evidence()
    forged["decision"] = {**forged["decision"], **tamper}
    with pytest.raises(ValidationError):
        FusionResult.model_validate(forged)


def test_v6_results_round_trip_and_pass_phase_3_intake() -> None:
    result = decide(FLOOD)
    assert FusionResult.model_validate(result.evidence()) == result
    envelope = result.to_envelope(producer="test", trace_id="a" * 32)
    assert envelope.event_version == 3
    accepted = parse_final_anomaly(serialize_envelope(envelope))
    assert accepted.result == result


def test_only_v6_may_abstain_for_the_network() -> None:
    result = decide(requested_mode="learning", bundle_id=None, operating_point=None)
    forged = result.evidence()
    v4 = FusionPolicy.from_settings(FusionSettings.model_validate({"app_env": Environment.TEST}))
    forged["policy"] = v4.model_dump(mode="json")
    forged["fusion_version"] = v4.version
    forged.pop("decision")
    with pytest.raises(ValidationError):
        FusionResult.model_validate(forged)
