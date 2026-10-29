"""Novelty against a clean baseline and fusion ``weighted-mean-v5``."""

import json
import math
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid5

import pytest
from pydantic import ValidationError

from packages.config import Environment, FusionSettings
from packages.features import FEATURE_SET_V3, EventFeatureVector, FeatureVectorV3, feature_names
from packages.fusion.contracts import FusionResult, contribution
from packages.fusion.engine import fuse
from packages.fusion.errors import DetectorUnavailableError, NoveltyBaselineError
from packages.fusion.novelty import (
    NoveltyBaseline,
    assess_novelty,
    evidence_of,
    fit_baseline,
    load_baseline,
    novelty_features,
    novelty_score,
)
from packages.fusion.policy import FusionPolicy
from packages.immune.intake import parse_final_anomaly
from packages.kafka import serialize_envelope
from tests.unit.fusion.helpers import results, version

AT = datetime(2026, 10, 28, 12, 0, tzinfo=UTC)
NAMESPACE = UUID("0d6c6c3e-8b9a-4c55-a1c7-35f0a4f7e0aa")
BUDGETS = (0.01, 0.001, 0.0001)
SHA = "0" * 64


def clean_values(rng: random.Random) -> dict[str, int | float]:
    """A plausible quiet host: small counts that vary."""
    connections = rng.randint(0, 30)
    return {
        "failed_logins_1m": rng.choice([0, 0, 0, 1]),
        "failed_logins_5m": rng.choice([0, 0, 1, 2]),
        "successful_logins_5m": rng.randint(0, 3),
        "unique_source_ips_5m": rng.randint(0, 4),
        "unique_destination_ports_5m": rng.randint(0, 12),
        "connection_count_1m": connections,
        "connection_count_5m": connections * rng.randint(3, 5),
        "bytes_sent_5m": rng.randint(0, 3_000_000),
        "bytes_received_5m": rng.randint(0, 9_000_000),
        "process_spawn_count_5m": rng.randint(0, 6),
        "unique_processes_5m": rng.randint(0, 6),
        "event_rate": round(rng.uniform(0, 12), 3),
        "failed_logins_external_5m": 0,
        "failed_login_usernames_5m": rng.choice([0, 0, 1]),
        "login_failure_ratio_5m": rng.choice([0.0, 0.0, 0.5]),
        "external_connection_count_5m": rng.randint(0, 40),
        "external_inbound_ports_5m": rng.choice([0, 0, 1]),
        "external_bytes_sent_5m": rng.randint(0, 1_000_000),
        "unique_destination_ips_5m": rng.randint(0, 15),
        "dominant_signature_connections_1m": min(connections, rng.randint(0, 6)),
        "unique_destination_ports_1m": rng.randint(0, 6),
        "unique_destination_ips_1m": rng.randint(0, 8),
    }


def baseline(rows: int = 6_000, seed: int = 7) -> NoveltyBaseline:
    rng = random.Random(seed)
    half = [clean_values(rng) for _ in range(rows)]
    return fit_baseline(
        FEATURE_SET_V3,
        half[: rows // 2],
        half[rows // 2 :],
        budgets=BUDGETS,
        period_start=AT - timedelta(days=7),
        period_end=AT - timedelta(days=1),
        created_at=AT,
    )


def host(**values: int | float) -> EventFeatureVector:
    features = clean_values(random.Random(1)) | values
    vector = FeatureVectorV3(
        host_id="novel-host",
        as_of=AT,
        known_at=AT,
        hour_of_day=AT.hour,
        day_of_week=AT.weekday(),
        **features,  # type: ignore[arg-type]
    )
    return EventFeatureVector.from_vector(
        uuid5(NAMESPACE, json.dumps(values, sort_keys=True)), vector
    )


def v5(learned: NoveltyBaseline, **changes: object) -> FusionPolicy:
    settings = FusionSettings.model_validate(
        {
            "app_env": Environment.TEST,
            "fusion_algorithm": "weighted-mean-v5",
            "fusion_novelty_baseline_path": "baseline.json",
            "fusion_novelty_baseline_sha256": learned.sha256,
            **changes,
        }
    )
    return FusionPolicy.from_settings(settings, novelty_baseline=learned)


def inputs(vector: EventFeatureVector) -> dict:  # type: ignore[type-arg]
    return {
        name: contribution(name, result, vector, expected_version=version(result))
        for name, result in results(vector, (0.3, 0.3, 0.3)).items()
    }


# --------------------------------------------------------------------- baseline


def test_novelty_reads_every_windowed_feature() -> None:
    names = novelty_features(FEATURE_SET_V3)
    assert "hour_of_day" not in names
    assert "dominant_signature_connections_1m" in names
    assert set(names) == set(feature_names(FEATURE_SET_V3)) - {"hour_of_day", "day_of_week"}


def test_evidence_counts_only_the_upper_tail() -> None:
    learned = baseline()
    assert learned.share_below("connection_count_1m", 0) == 0.0
    assert learned.evidence({"connection_count_1m": 0})["connection_count_1m"] == 0.0
    assert learned.share_below("connection_count_1m", 10_000) == pytest.approx(1.0)
    saturated = evidence_of(1.0, learned.reference_rows)
    assert saturated == pytest.approx(math.log10(3_001))
    maximum = learned.knots["connection_count_1m"][-1][0]
    assert learned.feature_evidence("connection_count_1m", maximum) < saturated
    just_above = learned.feature_evidence("connection_count_1m", maximum + 1)
    far_above = learned.feature_evidence("connection_count_1m", 10_000)
    assert saturated < just_above < far_above
    assert far_above == pytest.approx(saturated + math.log10(10_001 / (1 + maximum)))


def test_thresholds_hold_the_budget_on_fresh_clean_traffic() -> None:
    learned = baseline()
    policy = v5(learned).novelty
    assert policy is not None
    assert learned.thresholds[0] < learned.thresholds[1] < learned.thresholds[2]
    rng = random.Random(99)
    fresh = [clean_values(rng) for _ in range(4_000)]
    fired = sum(assess_novelty(policy, learned, row).score > 0 for row in fresh)
    assert fired / len(fresh) < 0.03  # medium budget 1%, with sampling slack


def test_the_score_maps_onto_the_level_starts() -> None:
    learned = baseline()
    policy = v5(learned).novelty
    assert policy is not None
    medium, high, critical = policy.thresholds
    assert novelty_score(policy, medium) == 0
    assert novelty_score(policy, (medium + high) / 2) == pytest.approx(0.6)
    assert novelty_score(policy, high) == pytest.approx(0.7)
    assert novelty_score(policy, critical) == pytest.approx(0.9)
    above = [novelty_score(policy, critical * f) for f in (1.5, 3, 30)]
    assert above == sorted(above)
    assert all(0.9 < s < 1 for s in above)


def test_a_compressed_feature_keeps_a_lower_bound() -> None:
    rng = random.Random(3)
    rows = [clean_values(rng) | {"bytes_sent_5m": i} for i in range(10_000)]
    learned = fit_baseline(
        FEATURE_SET_V3,
        rows,
        rows[:2_000],
        budgets=BUDGETS,
        period_start=AT - timedelta(days=1),
        period_end=AT,
        created_at=AT,
    )
    assert len(learned.knots["bytes_sent_5m"]) <= 4_096
    for value in (10, 5_000, 9_990):
        assert learned.share_below("bytes_sent_5m", value) <= value / 10_000 + 1e-12


def test_the_baseline_file_must_be_the_approved_one(tmp_path: Path) -> None:
    learned = baseline(rows=400)
    path = tmp_path / "baseline.json"
    path.write_text(learned.model_dump_json())
    assert load_baseline(path, learned.sha256) == learned
    with pytest.raises(NoveltyBaselineError):
        load_baseline(path, SHA)
    path.write_text("{}")
    with pytest.raises(NoveltyBaselineError):
        load_baseline(path, learned.sha256)
    with pytest.raises(NoveltyBaselineError):
        load_baseline(tmp_path / "missing.json", learned.sha256)


# ------------------------------------------------------------------------ fusion


def test_a_quiet_host_is_not_novel_and_a_flood_is() -> None:
    learned = baseline()
    policy = v5(learned)
    quiet = fuse(host(), inputs(host()), policy, novelty_baseline=learned)
    assert quiet.novelty is not None
    assert quiet.novelty.score == 0
    assert "NOVELTY_SIGNAL" not in quiet.reason_codes
    assert quiet.final_anomaly_score == pytest.approx(0.3)
    # 400 identical connections a minute: below CONNECTION_FLOOD (1 000), so no danger
    # rule fires; only novelty sees it.
    flood = host(dominant_signature_connections_1m=400, connection_count_1m=400)
    result = fuse(flood, inputs(flood), policy, novelty_baseline=learned)
    assert result.danger is not None
    assert result.danger.score == 0
    assert result.novelty is not None
    assert result.novelty.score > 0.9
    assert result.novelty.top[0].feature in {
        "dominant_signature_connections_1m",
        "connection_count_1m",
    }
    assert result.final_anomaly_score == result.novelty.score
    assert result.detection_level == "critical"
    assert "NOVELTY_SIGNAL" in result.reason_codes
    assert FusionResult.model_validate(result.evidence()) == result


def test_tampered_novelty_evidence_is_rejected() -> None:
    learned = baseline()
    flood = host(dominant_signature_connections_1m=400, connection_count_1m=400)
    result = fuse(flood, inputs(flood), v5(learned), novelty_baseline=learned)
    document = result.model_dump(mode="json")
    document["final_anomaly_score"] = result.anomaly_score
    with pytest.raises(ValidationError):
        FusionResult.model_validate(document)
    document = result.model_dump(mode="json")
    document["reason_codes"] = [c for c in document["reason_codes"] if c != "NOVELTY_SIGNAL"]
    with pytest.raises(ValidationError):
        FusionResult.model_validate(document)


def test_v5_refuses_to_run_without_its_baseline_or_on_another_feature_set() -> None:
    learned = baseline()
    policy = v5(learned)
    with pytest.raises(DetectorUnavailableError):
        fuse(host(), inputs(host()), policy)
    other = baseline(seed=8)
    with pytest.raises(DetectorUnavailableError):
        fuse(host(), inputs(host()), policy, novelty_baseline=other)


def test_the_baseline_is_part_of_the_fusion_version() -> None:
    assert v5(baseline()).version != v5(baseline(seed=8)).version


def test_earlier_algorithms_serialize_without_novelty() -> None:
    settings = FusionSettings.model_validate({"app_env": Environment.TEST})
    v4 = FusionPolicy.from_settings(settings)
    result = fuse(host(), inputs(host()), v4)
    evidence = result.evidence()
    assert "novelty" not in evidence
    assert "novelty" not in evidence["policy"]


def test_the_immune_intake_accepts_a_novelty_result() -> None:
    learned = baseline()
    flood = host(dominant_signature_connections_1m=400, connection_count_1m=400)
    result = fuse(flood, inputs(flood), v5(learned), novelty_baseline=learned)
    envelope = result.to_envelope(producer="test", trace_id="a" * 32)
    accepted = parse_final_anomaly(serialize_envelope(envelope))
    assert accepted.result.novelty == result.novelty


def test_settings_pin_the_baseline_only_for_v5() -> None:
    with pytest.raises(ValidationError):
        FusionSettings.model_validate(
            {"app_env": Environment.TEST, "fusion_algorithm": "weighted-mean-v5"}
        )
    with pytest.raises(ValidationError):
        FusionSettings.model_validate(
            {"app_env": Environment.TEST, "fusion_novelty_baseline_sha256": SHA}
        )
    settings = FusionSettings.model_validate({"app_env": Environment.TEST})
    with pytest.raises(ValueError, match="novelty baseline"):
        FusionPolicy.from_settings(settings, novelty_baseline=baseline(rows=400))
