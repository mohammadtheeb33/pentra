"""Dynamic detection levels: specification bands, bounded adaptation and stored evidence."""

import hashlib
import json
import random
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid5

import pytest
from pydantic import ValidationError

from packages.config import DetectionLevelSettings, Environment
from packages.fusion.contracts import FusionResult
from packages.fusion.engine import fuse
from packages.fusion.levels import (
    DETECTION_LEVELS,
    LevelEvidence,
    LevelPolicy,
    LevelThresholds,
    ScoreSample,
    adapt,
    history_fingerprint,
    quantile,
    shifted,
)
from packages.fusion.policy import FusionPolicy
from tests.unit.detection.samples import sample
from tests.unit.fusion.helpers import policy, signals

NOW = datetime(2026, 10, 21, 14, 30, tzinfo=UTC)
NAMESPACE = UUID("2f4d3c55-1b6e-4c1a-9a51-6f7d3c3a1e01")


def levels(**changes: object) -> LevelPolicy:
    """The central defaults with explicit test overrides."""
    settings = DetectionLevelSettings.model_validate({"app_env": Environment.TEST, **changes})
    return LevelPolicy.from_settings(settings)


def history(scores: list[float], *, start: datetime, step: timedelta) -> list[ScoreSample]:
    """Scores observed at ``start``, ``start + step``, ... with stable ids."""
    return [
        ScoreSample(
            anomaly_id=uuid5(NAMESPACE, f"{start.isoformat()}/{index}"),
            observed_at=start + index * step,
            score=score,
        )
        for index, score in enumerate(scores)
    ]


def test_default_starts_are_the_specification_bands() -> None:
    base = levels().base
    assert base.starts == (0.3, 0.5, 0.7, 0.9)
    expected = {
        0.0: "none",
        0.29: "none",
        0.3: "low",
        0.49: "low",
        0.5: "medium",
        0.69: "medium",
        0.7: "high",
        0.89: "high",
        0.9: "critical",
        1.0: "critical",
    }
    for score, level in expected.items():
        assert base.level(score) == level, score


def test_warm_up_uses_the_base_starts_without_shift() -> None:
    evidence = adapt(levels(), [], observed_at=NOW)
    assert evidence.context == "base"
    assert evidence.offset == 0
    assert evidence.context_quantile is None
    assert evidence.thresholds == levels().base
    assert evidence.history_size == evidence.context_size == 0


def test_too_few_samples_stay_at_base() -> None:
    samples = history([0.45] * 49, start=NOW - timedelta(hours=10), step=timedelta(minutes=5))
    evidence = adapt(levels(min_host_hour_samples=100), samples, observed_at=NOW)
    assert evidence.context == "base"
    assert evidence.history_size == 49


def test_noisy_host_raises_its_starts_by_a_bounded_offset() -> None:
    # 60 samples in the last 5 hours, none in the current hour on earlier days.
    samples = history([0.4] * 60, start=NOW - timedelta(hours=5), step=timedelta(minutes=4))
    evidence = adapt(levels(), samples, observed_at=NOW)
    assert evidence.context == "host"
    assert evidence.context_quantile == pytest.approx(0.4)
    assert evidence.offset == pytest.approx(0.15)  # 0.4 + 0.05 - 0.3, at the raise cap
    starts = evidence.thresholds
    assert starts.low == pytest.approx(0.45)
    assert starts.medium == pytest.approx(0.5 + 0.15 * 0.5 / 0.7)
    assert starts.high == pytest.approx(0.7 + 0.15 * 0.3 / 0.7)
    assert starts.critical == pytest.approx(0.9 + 0.15 * 0.1 / 0.7)
    assert starts.level(0.42) == "none"  # low at base, routine on this host


def test_quiet_host_lowers_its_starts_by_at_most_max_lower() -> None:
    samples = history([0.0] * 60, start=NOW - timedelta(hours=5), step=timedelta(minutes=4))
    evidence = adapt(levels(), samples, observed_at=NOW)
    assert evidence.offset == pytest.approx(-0.05)
    assert evidence.thresholds.low == pytest.approx(0.25)
    assert evidence.thresholds.level(0.26) == "low"


def test_same_hour_context_wins_when_it_has_enough_samples() -> None:
    # The nightly-backup case: this host is routinely busy at 14:00 UTC.
    samples: list[ScoreSample] = []
    for day in range(1, 7):
        start = NOW.replace(minute=0) - timedelta(days=day)
        samples += history([0.55] * 6, start=start, step=timedelta(minutes=9))
    # A calm last day otherwise.
    samples += history([0.05] * 60, start=NOW - timedelta(hours=6), step=timedelta(minutes=5))
    evidence = adapt(levels(), samples, observed_at=NOW)
    assert evidence.context == "host_hour"
    assert evidence.context_hour == 14
    assert evidence.context_size == 36
    assert evidence.offset == pytest.approx(0.15)
    other_hour = adapt(levels(), samples, observed_at=NOW + timedelta(hours=3))
    assert other_hour.context == "host"
    assert other_hour.offset < 0


def test_alarming_scores_are_never_learned_as_normal() -> None:
    """An ongoing attack (scores at or above the base high start) cannot shift the starts."""
    calm = history([0.1] * 60, start=NOW - timedelta(hours=6), step=timedelta(minutes=5))
    attack = history([0.95] * 500, start=NOW - timedelta(hours=1), step=timedelta(seconds=7))
    with_attack = adapt(levels(), calm + attack, observed_at=NOW)
    without = adapt(levels(), calm, observed_at=NOW)
    assert with_attack.thresholds == without.thresholds
    assert with_attack.history_size == 560


def test_future_and_concurrent_samples_are_ignored() -> None:
    past = history([0.1] * 60, start=NOW - timedelta(hours=6), step=timedelta(minutes=5))
    future = history([0.65] * 60, start=NOW, step=timedelta(minutes=1))
    assert adapt(levels(), past + future, observed_at=NOW).thresholds == (
        adapt(levels(), past, observed_at=NOW).thresholds
    )


def test_adaptation_can_be_disabled() -> None:
    samples = history([0.6] * 200, start=NOW - timedelta(hours=8), step=timedelta(minutes=2))
    evidence = adapt(levels(detection_level_adaptive=False), samples, observed_at=NOW)
    assert evidence.context == "base"
    assert evidence.thresholds == levels().base


def test_random_histories_keep_every_invariant() -> None:
    """25 random histories and policies: order, (0, 1), bounded and monotone."""
    for seed in range(25):
        rng = random.Random(seed)
        policy_ = levels(
            detection_level_max_raise=rng.choice((0.0, 0.05, 0.15, 0.3)),
            detection_level_max_lower=rng.choice((0.0, 0.05, 0.2)),
            detection_level_quantile=rng.choice((0.5, 0.9, 0.95, 0.99)),
            detection_level_min_host_samples=rng.randint(1, 80),
            detection_level_min_host_hour_samples=rng.randint(1, 40),
        )
        scores = [rng.random() for _ in range(rng.randint(0, 400))]
        samples = history(
            scores, start=NOW - timedelta(days=7), step=timedelta(minutes=rng.randint(1, 30))
        )
        evidence = adapt(policy_, samples, observed_at=NOW)
        starts = evidence.thresholds.starts
        assert all(0 < start < 1 for start in starts)
        assert list(starts) == sorted(set(starts))
        assert -policy_.max_lower <= evidence.offset <= policy_.max_raise
        bound = policy_.max_raise * (1 - policy_.base.critical) / (1 - policy_.base.low)
        assert abs(evidence.thresholds.critical - policy_.base.critical) <= bound + 1e-12
        evidence.check(policy_)
        previous = 0
        for index in range(101):
            level = DETECTION_LEVELS.index(evidence.thresholds.level(index / 100))
            assert level >= previous
            previous = level


def test_quantile_matches_linear_interpolation() -> None:
    assert quantile([0.5], 0.95) == 0.5
    assert quantile([0.0, 1.0], 0.5) == 0.5
    assert quantile([3.0, 1.0, 2.0, 4.0], 0.95) == pytest.approx(3.85)
    with pytest.raises(ValueError, match="quantile needs values"):
        quantile([], 0.5)


def test_fingerprint_is_order_free_and_value_sensitive() -> None:
    samples = history([0.1, 0.2, 0.3], start=NOW - timedelta(hours=1), step=timedelta(minutes=1))
    assert history_fingerprint(samples) == history_fingerprint(list(reversed(samples)))
    changed = [samples[0], samples[1], samples[2].model_copy(update={"score": 0.31})]
    assert history_fingerprint(samples) != history_fingerprint(changed)


def test_evidence_check_rejects_every_tampered_value() -> None:
    policy_ = levels()
    samples = history([0.4] * 60, start=NOW - timedelta(hours=5), step=timedelta(minutes=4))
    evidence = adapt(policy_, samples, observed_at=NOW)
    evidence.check(policy_)
    tampered: list[dict[str, object]] = [
        {"offset": 0.1},
        {"thresholds": policy_.base},
        {"context": "base"},
        {"context_size": 10},
        {"context_quantile": 0.2},
        {"context_hour": 3},
    ]
    for change in tampered:
        with pytest.raises(ValueError, match=r"context|offset|thresholds|hour|samples"):
            evidence.model_copy(update=change).check(policy_)
    with pytest.raises(ValueError, match="adaptation"):
        evidence.check(levels(detection_level_adaptive=False))


def test_settings_refuse_unordered_or_unbounded_levels() -> None:
    for changes in (
        {"detection_level_medium": 0.3},
        {"detection_level_critical": 0.69},
        {"detection_level_max_lower": 0.3},
        {"detection_level_low": True},
        {"detection_level_critical": 1.0},
        {"detection_level_max_samples": 20, "detection_level_host_hour_days": 30},
    ):
        with pytest.raises(ValidationError):
            DetectionLevelSettings.model_validate({"app_env": Environment.TEST, **changes})
    with pytest.raises(ValidationError):
        LevelThresholds(low=0.5, medium=0.5, high=0.7, critical=0.9)


def test_fused_result_carries_its_level_and_rejects_a_forged_one() -> None:
    result = fuse(sample(1), signals((0.8, 0.9, 0.7)), policy())
    assert result.policy.algorithm == "weighted-mean-v3"
    assert result.final_anomaly_score == pytest.approx(0.82)
    assert result.detection_level == "high"
    assert result.level_evidence is not None
    assert result.level_evidence.context == "base"
    assert result.to_envelope(producer="test", trace_id="a" * 32).event_version == 2
    stored = result.evidence()
    assert FusionResult.model_validate(stored) == result
    for forged in ({"detection_level": "low"}, {"detection_level": None}):
        with pytest.raises(ValidationError):
            FusionResult.model_validate({**stored, **forged})


def test_results_without_levels_serialize_as_before() -> None:
    """Stored v2 evidence keeps validating, versioning and serializing unchanged."""
    v2 = FusionPolicy.model_validate(
        {**policy().model_dump(), "algorithm": "weighted-mean-v2", "levels": None}
    )
    # Neither levels, danger rules, novelty, a network policy nor corroboration existed when
    # v2 versions were recorded.
    legacy = v2.model_dump(
        mode="json", exclude={"levels", "danger", "novelty", "network", "corroboration"}
    )
    digest = hashlib.sha256(
        json.dumps(legacy, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert v2.version == f"v1:{digest}"
    result = fuse(sample(1), signals(), v2)
    assert result.detection_level is None
    assert result.level_evidence is None
    payload = result.to_envelope(producer="test", trace_id="a" * 32)
    assert payload.event_version == 1
    assert "detection_level" not in payload.payload
    policy_payload = payload.payload["policy"]
    assert isinstance(policy_payload, dict)
    assert "levels" not in policy_payload
    assert FusionResult.model_validate(result.evidence()) == result
    with pytest.raises(ValidationError):
        FusionPolicy.model_validate({**v2.model_dump(), "levels": levels().model_dump()})


def test_shift_of_zero_is_the_identity() -> None:
    assert shifted(levels().base, 0.0) == levels().base


def test_level_evidence_is_strict_json() -> None:
    evidence = adapt(levels(), [], observed_at=NOW)
    assert LevelEvidence.model_validate_json(evidence.model_dump_json()) == evidence
