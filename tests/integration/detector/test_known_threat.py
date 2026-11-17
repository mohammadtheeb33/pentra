"""The known-threat training job on a real PostgreSQL (Step 2.13, annex F).

Two labelled histories of one network: attacks no danger rule fires on (the model adds
value and becomes eligible), and attacks the rules already catch (it only reproduces them,
so it stays shadow evidence). Weak labels never become positives.
"""

import random
from datetime import datetime, timedelta
from uuid import UUID

import pytest

from ml.training.known_threat import train_known_threat
from packages.config import DetectionLifecycleSettings, KnownThreatSettings
from packages.control.contracts import KnownTrainParams
from packages.database import Database
from packages.database.models import EventLabelRecord
from packages.detection_lifecycle.clean import safety_rules
from packages.model_registry.domain import ModelKey
from packages.supervised import SupervisedParameters
from tests.integration.database.test_network_scope_migration import _network
from tests.integration.detector.test_network_lifecycle import (
    AUDIT,
    DAY,
    FUSION,
    QUIET,
    T0,
    collect,
    real_registry,
    scan,
)
from tests.unit.fusion.test_novelty import clean_values

pytestmark = pytest.mark.integration
LIFECYCLE = DetectionLifecycleSettings(detection_embargo_seconds=3_600)
KNOWN = KnownThreatSettings()
STEALTH = QUIET | {"unique_destination_ports_5m": 30, "unique_destination_ips_5m": 30}
"""Wider than this network ever is, below every danger rule."""
FAST = SupervisedParameters(n_estimators=60, n_jobs=1)


async def history(
    database: Database, net: UUID, attack: dict[str, int | float]
) -> dict[datetime, str]:
    """Six days, six vectors an hour; 30 analyst cases of three attack vectors each."""
    cases: dict[datetime, str] = {}
    for case in range(30):
        start = T0 + timedelta(hours=4 + case * 4.6)
        start = start.replace(minute=0, second=0, microsecond=0)
        for step in range(3):
            cases[start + timedelta(minutes=10 * step)] = f"case-{case}"
    rule_hits = {T0 + timedelta(hours=2.5 + 24 * day) for day in range(6)}  # unlabelled scans

    def values(at: datetime, rng: random.Random) -> dict[str, int | float]:
        if at in cases:
            return attack
        if at in rule_hits:
            return scan(200)
        return clean_values(rng)

    vectors = await collect(database, net, T0, T0 + 6 * DAY, per_hour=6, values=values)
    async with database.transaction() as session:
        for vector in vectors:
            if vector.window_end in cases:
                session.add(
                    EventLabelRecord(
                        event_id=vector.event_id,
                        host_id=vector.host_id,
                        label="malicious",
                        scenario="analyst_case",
                        source="analyst",
                        source_ref=cases[vector.window_end],
                        labelled_by="analyst@example.test",
                    )
                )
    return cases


def params(net: UUID) -> KnownTrainParams:
    return KnownTrainParams(
        network_id=net, model_version="v1", since=T0, until=T0 + 6 * DAY, feature_set="3.0"
    )


async def test_attacks_beyond_the_rules_make_an_eligible_model(
    migrated_database: Database,
) -> None:
    net = await _network(migrated_database)
    await history(migrated_database, net, STEALTH)
    registry = real_registry(migrated_database)
    report = await train_known_threat(
        migrated_database,
        registry,
        params=params(net),
        known=KNOWN,
        lifecycle=LIFECYCLE,
        danger=safety_rules(FUSION),
        audit=AUDIT,
        parameters=FAST,
    )
    card = report["label_card"]
    assert card["confirmed"]["malicious"] == 90
    assert card["confirmed"]["malicious_groups"] == 30
    assert card["weak"]["malicious"] == 6  # the scans: counted, never positives
    verdict = report["eligibility"]
    assert verdict["eligible"], verdict["reasons"]
    assert verdict["added_share"] == 1.0
    assert report["evaluation"]["confirmed"]["threats"] >= 5
    assert report["bundle_id"] is None  # no active bundle to extend
    version = await registry.get_version(
        ModelKey(model_type="known_threat", model_name=f"known-{net.hex}", version="v1")
    )
    assert version.network_id == net
    assert version.metadata["known_eligible"] is True


async def test_a_model_that_only_reproduces_the_rules_stays_shadow(
    migrated_database: Database,
) -> None:
    net = await _network(migrated_database)
    await history(migrated_database, net, scan(200))
    registry = real_registry(migrated_database)
    report = await train_known_threat(
        migrated_database,
        registry,
        params=params(net),
        known=KNOWN,
        lifecycle=LIFECYCLE,
        danger=safety_rules(FUSION),
        audit=AUDIT,
        parameters=FAST,
    )
    verdict = report["eligibility"]
    assert not verdict["eligible"]
    assert verdict["added_share"] == 0.0
    assert any("beyond the danger rules" in reason for reason in verdict["reasons"])
    assert report["role"] == "shadow evidence only"
