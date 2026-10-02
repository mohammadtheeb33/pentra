"""The cached-memory document: one strict format, so anything else reads as corrupt."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from pydantic import ValidationError

from packages.immune_memory import ActionStats, Aggregate, Fingerprint, MemorySnapshot
from packages.immune_memory.cache import CACHE_FORMAT, CachedMemory, cache_parts

FINGERPRINT = Fingerprint.of("behavior", 1, "c" * 64)


def snapshot(revision: int = 3) -> MemorySnapshot:
    now = datetime(2026, 10, 2, tzinfo=UTC)
    aggregate = Aggregate(
        encounter_count=3,
        verified_threat_count=3,
        severity_rank_sum=9,
        actions={
            "rate_limit": ActionStats(),
            "deploy_honeypot": ActionStats(),
            "block": ActionStats(samples=3, successes=3),
            "isolate": ActionStats(),
        },
    )
    return MemorySnapshot(
        memory_id=uuid4(),
        fingerprint=FINGERPRINT,
        revision=revision,
        first_seen=now - timedelta(days=2),
        last_seen=now,
        aggregate=aggregate,
        best_action="block",
    )


def test_keys_carry_type_version_and_digest_only() -> None:
    assert cache_parts(FINGERPRINT) == ("behavior", "v1", "c" * 64)


def test_values_negatives_and_fences_round_trip() -> None:
    value = CachedMemory(format=CACHE_FORMAT, version=3, found=True, memory=snapshot())
    assert CachedMemory.model_validate(value.model_dump(mode="json")) == value
    negative = CachedMemory(format=CACHE_FORMAT, version=0)
    assert (negative.found, negative.memory) == (False, None)
    fence = CachedMemory(format=CACHE_FORMAT, version=4, fence=True)
    assert CachedMemory.model_validate(fence.model_dump(mode="json")) == fence


@pytest.mark.parametrize(
    "document",
    [
        {"format": "adis.immune-memory.v2", "version": 0},
        {"format": CACHE_FORMAT, "version": -1},
        {"format": CACHE_FORMAT, "version": "3"},
        {"format": CACHE_FORMAT, "version": 3, "found": True},  # found without memory
        {"format": CACHE_FORMAT, "version": 2},  # a negative value must be version 0
        {"format": CACHE_FORMAT, "version": 0, "fence": True},  # a fence names a revision
        {"format": CACHE_FORMAT, "version": 3, "fence": True, "found": True},
        {"format": CACHE_FORMAT, "version": 0, "unexpected": 1},
    ],
)
def test_anything_else_is_refused(document: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        CachedMemory.model_validate(document)


def test_a_value_must_carry_its_own_revision() -> None:
    with pytest.raises(ValidationError):
        CachedMemory(format=CACHE_FORMAT, version=2, found=True, memory=snapshot(revision=3))


def test_a_snapshot_whose_best_action_disagrees_with_its_counts_is_refused() -> None:
    document = CachedMemory(format=CACHE_FORMAT, version=3, found=True, memory=snapshot())
    tampered = document.model_dump(mode="json")
    tampered["memory"]["best_action"] = "isolate"
    with pytest.raises(ValidationError):
        CachedMemory.model_validate(tampered)
