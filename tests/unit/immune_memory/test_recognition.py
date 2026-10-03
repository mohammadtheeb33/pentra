"""``recognition-v1``: what memory tells a decision, exactly, and never more."""

import ast
from datetime import UTC, datetime, timedelta
from fractions import Fraction
from pathlib import Path
from typing import Any, Final
from uuid import uuid4

import pytest
from pydantic import ValidationError

from packages.config import Environment, ImmuneMemorySettings
from packages.immune_memory import (
    RECOGNITION_RULE,
    ActionHistory,
    Aggregate,
    Contribution,
    Fingerprint,
    MemoryContext,
    MemorySnapshot,
    Recognition,
    RecognitionPolicy,
    recognize,
    without,
)
from packages.response import MemorySignal

ROOT: Final = Path(__file__).resolve().parents[3]
FINGERPRINT: Final = Fingerprint.of("behavior", 1, "d" * 64)
NOW: Final = datetime(2026, 10, 2, 12, tzinfo=UTC)
POLICY: Final = RecognitionPolicy()


def snapshot(
    *,
    verified: int = 0,
    false_positives: int = 0,
    successes: int = 0,
    failures: int = 0,
    last_seen: datetime = NOW,
) -> MemorySnapshot:
    """A memory of ``verified`` threats (the first ones blocked) and ``false_positives``."""
    outcomes = [True] * successes + [False] * failures
    assert len(outcomes) <= verified
    contributions = [
        Contribution(
            classification="verified_threat",
            severity="high",
            action="block" if index < len(outcomes) else None,
            action_success=outcomes[index] if index < len(outcomes) else None,
        )
        for index in range(verified)
    ] + [
        Contribution(classification="false_positive", severity="low")
        for _ in range(false_positives)
    ]
    aggregate = Aggregate.of(contributions)
    return MemorySnapshot(
        memory_id=uuid4(),
        fingerprint=FINGERPRINT,
        revision=max(1, verified + false_positives),
        first_seen=last_seen - timedelta(days=1),
        last_seen=last_seen,
        aggregate=aggregate,
        best_action=aggregate.best_action,
    )


def recognized(
    memory: MemorySnapshot | None, *, policy: RecognitionPolicy = POLICY, as_of: datetime = NOW
) -> MemoryContext:
    return recognize(memory, FINGERPRINT, policy=policy, as_of=as_of, source="database")


def test_no_memory_is_unknown_and_claims_no_evidence() -> None:
    context = recognize(None, FINGERPRINT, policy=POLICY, as_of=NOW, source="cache")
    assert (context.status, context.recognition, context.known_threat) == (
        "not_found",
        "no_memory",
        False,
    )
    assert (context.evidence_strength, context.encounter_count) == ("none", 0)
    assert (context.memory_revision, context.historical_best_action) == (None, None)
    assert (context.fingerprint, context.fingerprint_version) == (FINGERPRINT.value, 1)
    assert (context.source, context.thresholds) == ("cache", POLICY)
    assert context.rules["recognition"] == RECOGNITION_RULE
    assert context.signal() == MemorySignal(recognized=False, false_positive_history=False)


@pytest.mark.parametrize(
    ("verified", "false_positives", "expected", "strength"),
    [
        (0, 0, "no_memory", "none"),  # every encounter retracted
        (1, 0, "insufficient_evidence", "insufficient"),
        (2, 0, "recognized", "sufficient"),
        (9, 0, "recognized", "sufficient"),
        (0, 1, "false_positive_history", "none"),  # a false positive alone is never known
        (0, 5, "false_positive_history", "none"),
        (1, 1, "false_positive_history", "insufficient"),  # named before low evidence
        (2, 2, "false_positive_history", "sufficient"),  # 1/2: at the threshold
        (3, 2, "recognized", "sufficient"),  # 2/5: visible, below the threshold
    ],
)
def test_known_means_verified_evidence_without_a_false_positive_history(
    verified: int, false_positives: int, expected: Recognition, strength: str
) -> None:
    context = recognized(snapshot(verified=verified, false_positives=false_positives))
    assert (context.status, context.recognition, context.evidence_strength) == (
        "found",
        expected,
        strength,
    )
    assert context.known_threat is (expected == "recognized")
    assert context.false_positive_history is (expected == "false_positive_history")
    assert (context.verified_threat_count, context.false_positive_count) == (
        verified,
        false_positives,
    )
    assert context.encounter_count == verified + false_positives
    total = verified + false_positives
    assert context.false_positive_ratio == (None if total == 0 else false_positives / total)
    assert context.signal() == MemorySignal(
        recognized=context.known_threat,
        false_positive_history=context.false_positive_history,
    )


def test_the_false_positive_threshold_is_compared_exactly() -> None:
    policy = RecognitionPolicy(max_false_positive_ratio=0.1)
    assert Fraction(0.1) > Fraction(1, 10)  # the binary float is slightly above 1/10
    at_threshold = recognized(snapshot(verified=9, false_positives=1), policy=policy)
    assert at_threshold.recognition == "false_positive_history"
    below = recognized(snapshot(verified=10, false_positives=1), policy=policy)
    assert below.recognition == "recognized"
    assert below.false_positive_count == 1  # still reported


def test_memory_older_than_the_window_is_stale_and_the_boundary_is_fresh() -> None:
    policy = RecognitionPolicy(max_age_days=30)
    edge = NOW - timedelta(days=30)
    assert recognized(snapshot(verified=2, last_seen=edge), policy=policy).known_threat
    stale = recognized(
        snapshot(verified=2, last_seen=edge - timedelta(microseconds=1)), policy=policy
    )
    assert (stale.recognition, stale.known_threat, stale.evidence_strength) == (
        "stale_memory",
        False,
        "sufficient",
    )
    # The first failing rule is the reason: too little evidence is named before age.
    old_and_thin = recognized(snapshot(verified=1, last_seen=edge - timedelta(days=1)))
    assert old_and_thin.recognition == "insufficient_evidence"
    # Age is measured from the anomaly being decided, not from the wall clock.
    replayed = recognized(
        snapshot(verified=2, last_seen=edge - timedelta(days=1)),
        policy=policy,
        as_of=NOW - timedelta(days=2),
    )
    assert replayed.recognition == "recognized"


def test_action_history_is_reported_with_its_sample_sizes_and_no_probability() -> None:
    context = recognized(snapshot(verified=4, successes=3, failures=1))
    assert (context.historical_best_action, context.historical_success_ratio) == ("block", 0.75)
    assert (context.historical_best_action_samples, context.response_sample_count) == (4, 4)
    assert context.action_history == {
        "block": ActionHistory(samples=4, successes=3, success_ratio=0.75)
    }
    thin = recognized(snapshot(verified=2, successes=2))
    assert thin.known_threat is True
    assert (thin.historical_best_action, thin.historical_success_ratio) == (None, None)
    assert thin.historical_best_action_samples == 0
    assert thin.action_history["block"] == ActionHistory(samples=2, successes=2, success_ratio=1)
    for invented in ("confidence", "probability", "memory_confidence", "authorized"):
        assert invented not in MemoryContext.model_fields


def test_another_fingerprint_is_never_matched() -> None:
    other = Fingerprint.of("behavior", 1, "e" * 64)
    with pytest.raises(ValueError, match="another fingerprint"):
        recognize(snapshot(verified=2), other, policy=POLICY, as_of=NOW, source="database")


@pytest.mark.parametrize(
    "values",
    [
        {"status": "found", "recognition": "recognized", "known_threat": False},
        {"status": "found", "recognition": "no_memory", "known_threat": True},
        {"status": "not_found"},
        {"status": "disabled", "recognition": "no_memory"},
        {
            "status": "found",
            "recognition": "recognized",
            "known_threat": True,
            "false_positive_history": True,
        },
        {"status": "not_found", "recognition": "no_memory", "memory_revision": 3},
        {"status": "invalid", "encounter_count": 2},
        {"status": "found", "recognition": "recognized", "known_threat": True, "extra": 1},
    ],
)
def test_an_inconsistent_context_cannot_be_built(values: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        MemoryContext.model_validate(values)


@pytest.mark.parametrize("status", ["no_fingerprint", "invalid", "disabled"])
def test_without_a_lookup_there_is_no_signal(status: str) -> None:
    context = MemoryContext.unavailable(status)  # type: ignore[arg-type]
    assert (context.recognition, context.known_threat, context.signal()) == (None, False, None)


def test_recognition_is_deterministic_and_round_trips() -> None:
    memory = snapshot(verified=5, false_positives=1, successes=3, failures=1)
    first = recognized(memory)
    assert recognized(memory) == first
    assert MemoryContext.model_validate(first.model_dump(mode="json")) == first
    assert MemoryContext.model_validate_json(first.model_dump_json()) == first


def test_thresholds_come_from_the_settings() -> None:
    settings = ImmuneMemorySettings.model_validate(
        {
            "app_env": Environment.TEST,
            "immune_memory_known_min_verified": 4,
            "immune_memory_max_false_positive_ratio": 0.25,
            "immune_memory_recognition_max_age_days": 90,
        }
    )
    assert RecognitionPolicy.from_settings(settings) == RecognitionPolicy(
        min_verified=4, max_false_positive_ratio=0.25, max_age_days=90
    )
    for name in (
        "immune_memory_known_min_verified",
        "immune_memory_max_false_positive_ratio",
        "immune_memory_recognition_max_age_days",
    ):
        with pytest.raises(ValidationError):
            ImmuneMemorySettings.model_validate({"app_env": Environment.TEST, name: True})
    with pytest.raises(ValidationError):
        ImmuneMemorySettings.model_validate(
            {"app_env": Environment.TEST, "immune_memory_max_false_positive_ratio": 0}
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
def test_phase4_execution_never_reads_immune_memory(path: Path) -> None:
    """A historical best action cannot authorize anything: execution never sees memory."""
    for module in _imports(path):
        assert not module.startswith(("packages.immune_memory", "apps.immune_engine")), (
            f"{path.name} imports {module}"
        )


def test_a_memory_without_one_encounter() -> None:
    """ADIS-P45-003: the deciding threat's own encounter can be left out exactly."""
    memory = snapshot(verified=3, successes=3)
    own = Contribution(
        classification="verified_threat", severity="high", action="block", action_success=True
    )
    rest = without(memory, own)
    assert (rest.revision, rest.first_seen, rest.last_seen) == (
        memory.revision,
        memory.first_seen,
        memory.last_seen,
    )
    assert rest.aggregate.verified_threat_count == 2
    assert (memory.best_action, rest.best_action) == ("block", None)  # 2 samples: too few
    context = recognize(
        rest, FINGERPRINT, policy=POLICY, as_of=NOW, source="cache", own_encounter_excluded=True
    )
    assert (context.own_encounter_excluded, context.verified_threat_count) == (True, 2)
    never_counted = Contribution(classification="false_positive", severity="low")
    with pytest.raises(ValidationError):
        without(memory, never_counted)
