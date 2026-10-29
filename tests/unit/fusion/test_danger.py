"""Danger escalation (fusion ``weighted-mean-v4``): rules, scores, levels and evidence."""

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid5

import pytest
from pydantic import ValidationError

from packages.config import DangerRuleSettings, Environment, FusionSettings
from packages.features import EventFeatureVector, FeatureVector, FeatureVectorV2
from packages.fusion.contracts import Contribution, FusionResult, contribution
from packages.fusion.danger import DangerPolicy, assess, rule_score
from packages.fusion.engine import fuse
from packages.fusion.levels import ScoreSample
from packages.fusion.policy import DetectorName, FusionPolicy
from packages.immune.intake import parse_final_anomaly
from packages.kafka import serialize_envelope
from tests.unit.fusion.helpers import results, version

AT = datetime(2026, 10, 27, 12, 0, tzinfo=UTC)
NAMESPACE = UUID("6a0c7a52-55a4-4d2c-9a8e-2f5e0d6b1c10")


def v4(**changes: object) -> FusionPolicy:
    """The central default policy (``weighted-mean-v4``) with explicit test overrides."""
    settings = FusionSettings.model_validate({"app_env": Environment.TEST, **changes})
    return FusionPolicy.from_settings(settings)


def host(*, v2: bool = False, **values: int | float) -> EventFeatureVector:
    """A quiet host's vector with the named features overridden."""
    base: dict[str, int | float] = {
        "failed_logins_1m": 0,
        "failed_logins_5m": 0,
        "successful_logins_5m": 1,
        "unique_source_ips_5m": 1,
        "unique_destination_ports_5m": 3,
        "connection_count_1m": 4,
        "connection_count_5m": 20,
        "bytes_sent_5m": 200_000,
        "bytes_received_5m": 800_000,
        "process_spawn_count_5m": 2,
        "unique_processes_5m": 2,
        "event_rate": 5.0,
    }
    if v2:
        base |= {
            "failed_logins_external_5m": 0,
            "failed_login_usernames_5m": 0,
            "login_failure_ratio_5m": 0.0,
            "external_connection_count_5m": 5,
            "external_inbound_ports_5m": 0,
            "external_bytes_sent_5m": 50_000,
            "unique_destination_ips_5m": 6,
        }
    base |= values
    kind = FeatureVectorV2 if v2 else FeatureVector
    vector = kind(
        host_id="danger-host",
        as_of=AT,
        known_at=AT,
        hour_of_day=AT.hour,
        day_of_week=AT.weekday(),
        **base,  # type: ignore[arg-type]
    )
    key = json.dumps(values, sort_keys=True) + str(v2)
    return EventFeatureVector.from_vector(uuid5(NAMESPACE, key), vector)


def inputs(
    vector: EventFeatureVector, scores: tuple[float, float, float] = (0.3, 0.3, 0.3)
) -> dict[DetectorName, Contribution]:
    return {
        name: contribution(name, result, vector, expected_version=version(result))
        for name, result in results(vector, scores).items()
    }


def test_values_map_onto_the_level_starts() -> None:
    policy = v4().danger
    assert policy is not None
    rule = DangerRuleSettings(
        signal="PORT_SCAN", feature="unique_destination_ports_5m", medium=50, high=150, critical=500
    )
    assert rule_score(rule, 49, policy) == 0
    assert rule_score(rule, 50, policy) == pytest.approx(0.5)
    assert rule_score(rule, 100, policy) == pytest.approx(0.6)
    assert rule_score(rule, 150, policy) == pytest.approx(0.7)
    assert rule_score(rule, 500, policy) == pytest.approx(0.9)
    above = [rule_score(rule, value, policy) for value in (600, 5_000, 1e9)]
    assert above == sorted(above)
    assert all(0.9 < score < 1 for score in above)


def test_a_scan_needs_many_ports_and_nearly_empty_connections() -> None:
    policy = v4().danger
    assert policy is not None
    scan = host(
        unique_destination_ports_5m=1000,
        connection_count_5m=1000,
        bytes_sent_5m=60_000,
        bytes_received_5m=40_000,
    )
    assessed = assess(policy, scan.features)
    assert assessed.signals[0].signal == "PORT_SCAN"
    assert assessed.score > 0.9
    # A high port count with ordinary payloads (browsing, captured mid-connection)
    # stays below the unconditional tier.
    busy = host(
        unique_destination_ports_5m=100,
        connection_count_5m=1000,
        bytes_sent_5m=3_000_000,
        bytes_received_5m=9_000_000,
    )
    assert assess(policy, busy.features).score == 0


def test_rules_on_absent_features_are_skipped() -> None:
    policy = v4().danger
    assert policy is not None
    quiet = host()  # feature set 1.0 has no external or destination-IP features
    assert assess(policy, quiet.features).signals == ()
    exfil = host(v2=True, external_bytes_sent_5m=400_000_000, bytes_sent_5m=400_000_000)
    assert [s.signal for s in assess(policy, exfil.features).signals] == ["EXFILTRATION"]


def test_brute_force_is_detected_after_five_attempts() -> None:
    policy = v4().danger
    assert policy is not None
    assert assess(policy, host(failed_logins_1m=4).features).score == 0
    assert assess(policy, host(failed_logins_1m=5).features).score == pytest.approx(0.5)


def test_final_score_is_the_higher_of_anomaly_and_danger() -> None:
    quiet = fuse(host(), inputs(host()), v4())
    assert quiet.anomaly_score == quiet.final_anomaly_score == pytest.approx(0.3)
    assert quiet.danger is not None
    assert quiet.danger.score == 0
    assert "DANGER_SIGNAL" not in quiet.reason_codes
    attack = host(failed_logins_1m=80)
    result = fuse(attack, inputs(attack), v4())
    assert result.anomaly_score == pytest.approx(0.3)
    assert result.final_anomaly_score > 0.9
    assert result.detection_level == "critical"
    assert "DANGER_SIGNAL" in result.reason_codes


def test_danger_keeps_its_base_level_when_the_host_thresholds_are_raised() -> None:
    attack = host(failed_logins_1m=15)  # exactly the "high" start
    noisy = [
        ScoreSample(
            anomaly_id=uuid5(NAMESPACE, str(i)),
            observed_at=AT - timedelta(hours=3) + i * timedelta(minutes=3),
            score=0.45,
        )
        for i in range(60)
    ]
    result = fuse(attack, inputs(attack), v4(), score_history=noisy)
    assert result.level_evidence is not None
    assert result.level_evidence.thresholds.high > 0.7  # adapted upwards
    assert result.detection_level == "high"


def test_tampered_danger_evidence_is_rejected() -> None:
    attack = host(failed_logins_1m=80)
    result = fuse(attack, inputs(attack), v4())
    document = result.model_dump(mode="json")
    document["final_anomaly_score"] = result.anomaly_score
    with pytest.raises(ValidationError):
        FusionResult.model_validate(document)


def test_earlier_algorithms_serialize_without_danger_fields() -> None:
    v3 = v4(fusion_algorithm="weighted-mean-v3")
    result = fuse(host(), inputs(host()), v3)
    evidence = result.evidence()
    assert "anomaly_score" not in evidence
    assert "danger" not in evidence
    assert "danger" not in evidence["policy"]
    assert "danger" not in json.dumps(v3.model_dump(mode="json", exclude={"danger"}))
    assert v3.danger is None
    assert result.anomaly_score is None


def test_the_immune_intake_accepts_a_danger_result() -> None:
    attack = host(failed_logins_1m=80)
    result = fuse(attack, inputs(attack), v4())
    envelope = result.to_envelope(producer="test", trace_id="a" * 32)
    accepted = parse_final_anomaly(serialize_envelope(envelope))
    assert accepted.result.final_anomaly_score == result.final_anomaly_score
    assert accepted.result.danger == result.danger


def test_rules_are_validated() -> None:
    with pytest.raises(ValidationError):
        DangerRuleSettings(
            signal="PORT_SCAN",
            feature="unique_destination_ports_5m",
            medium=150,
            high=50,
            critical=500,
        )
    policy = v4().danger
    assert policy is not None
    with pytest.raises(ValidationError):
        DangerPolicy(
            rules=(
                DangerRuleSettings(
                    signal="PORT_SCAN", feature="no_such_feature", medium=1, high=2, critical=3
                ),
            ),
            medium=policy.medium,
            high=policy.high,
            critical=policy.critical,
        )


def test_rules_load_from_central_configuration_json(monkeypatch: pytest.MonkeyPatch) -> None:
    rules = [
        {
            "signal": "BRUTE_FORCE",
            "feature": "failed_logins_1m",
            "medium": 3,
            "high": 6,
            "critical": 9,
        }
    ]
    monkeypatch.setenv("FUSION_DANGER_RULES", json.dumps(rules))
    settings = FusionSettings(_env_file=None)
    assert settings.fusion_danger_rules[0].medium == 3
    assert FusionPolicy.from_settings(settings).danger is not None


def test_a_scan_diluted_by_heavy_traffic_fires_the_unconditional_tier() -> None:
    policy = v4().danger
    assert policy is not None
    diluted = host(
        unique_destination_ports_5m=200,
        connection_count_5m=900,
        bytes_sent_5m=3_000_000,
        bytes_received_5m=6_000_000,
    )
    assessed = assess(policy, diluted.features)
    assert [item.signal for item in assessed.signals] == ["PORT_SCAN"]
    assert 0.5 < assessed.score < 0.7
