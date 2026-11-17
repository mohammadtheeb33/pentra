"""Detection context entries (Step 2.21-e): one class of one entity, by event time."""

import asyncio
from datetime import timedelta
from uuid import uuid4

import pytest

from apps.detector.fusion_context import CachedContextSource
from packages.control.contracts import NETWORK_JOBS, PARAMS, ContextEntryParams, parse_params
from packages.fusion.context import ContextEntry, suppressed_classes
from tests.unit.fusion.window_samples import (
    ENTITY,
    NETWORK,
    START,
    MemoryContext,
    entry,
    window_features,
)


def test_an_entry_mutes_one_danger_class_for_at_most_180_days() -> None:
    with pytest.raises(ValueError, match="one danger evidence class"):
        entry("known_threat")
    with pytest.raises(ValueError, match="within 180 days"):
        entry(days=181)
    with pytest.raises(ValueError, match="within 180 days"):
        ContextEntry(
            id=uuid4(),
            entity=ENTITY,
            evidence_class="scan_sweep",
            target_scope="any",
            created_at=START,
            expires_at=START,
        )


def test_activity_is_by_event_time() -> None:
    current = entry(created=START, days=1, revoked=START + timedelta(hours=2))
    assert not current.active(START - timedelta(seconds=1))
    assert current.active(START)
    assert current.active(START + timedelta(hours=1))
    assert not current.active(START + timedelta(hours=2))


def test_internal_only_needs_a_window_without_external_targets() -> None:
    entries = [entry("scan_sweep"), entry("exfil_volume", scope="any")]
    internal = window_features()
    external = window_features(out_external_peers_5m=1)
    assert set(suppressed_classes(entries, ENTITY, START, internal)) == {
        "scan_sweep",
        "exfil_volume",
    }
    assert set(suppressed_classes(entries, ENTITY, START, external)) == {"exfil_volume"}
    per_event = {"unique_destination_ports_5m": 3}  # no such feature: never internal-only
    assert set(suppressed_classes(entries, ENTITY, START, per_event)) == {"exfil_volume"}
    assert suppressed_classes(entries, "ip:10.20.0.9", START, internal) == {}


def test_the_earliest_entry_of_a_class_is_named() -> None:
    older = entry("scan_sweep", created=START - timedelta(days=3))
    newer = entry("scan_sweep", created=START - timedelta(days=1))
    assert suppressed_classes([newer, older], ENTITY, START, window_features()) == {
        "scan_sweep": older.id
    }


def test_the_cache_rereads_after_its_refresh() -> None:
    clock = [0.0]
    reader = MemoryContext([entry()])
    cache = CachedContextSource(reader, refresh_seconds=30, cache_size=2, clock=lambda: clock[0])
    assert len(asyncio.run(cache.entries(NETWORK))) == 1
    reader.entries_list.clear()
    assert len(asyncio.run(cache.entries(NETWORK))) == 1  # cached
    clock[0] = 31
    assert asyncio.run(cache.entries(NETWORK)) == ()


def test_the_job_creates_extends_or_revokes_with_complete_parameters() -> None:
    assert PARAMS["manage_context_entry"] is ContextEntryParams
    assert "manage_context_entry" in NETWORK_JOBS  # an administrator of the workspace
    network = str(NETWORK)
    created = parse_params(
        "manage_context_entry",
        {
            "network_id": network,
            "action": "create",
            "entity": ENTITY,
            "evidence_class": "scan_sweep",
            "owner": "IT security team",
            "expires_at": "2027-01-01T00:00:00+00:00",
        },
    )
    assert isinstance(created, ContextEntryParams)
    assert created.target_scope == "internal_only"
    for bad in (
        {"network_id": network, "action": "create", "entity": ENTITY},
        {"network_id": network, "action": "extend", "entry_id": str(uuid4())},
        {"network_id": network, "action": "revoke"},
        {
            "network_id": network,
            "action": "revoke",
            "entry_id": str(uuid4()),
            "expires_at": "2027-01-01T00:00:00+00:00",
        },
        {
            "network_id": network,
            "action": "create",
            "entity": "host:scanner",
            "evidence_class": "scan_sweep",
            "owner": "x",
            "expires_at": "2027-01-01T00:00:00+00:00",
        },
    ):
        with pytest.raises(ValueError, match="validation"):
            parse_params("manage_context_entry", bad)
