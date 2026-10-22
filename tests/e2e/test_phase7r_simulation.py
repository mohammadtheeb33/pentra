"""Remediation: simulation set v2 through the whole pipeline with the frozen v2 candidate.

The sixteen scenarios of ``tests/e2e/phase7/scenarios_v2.py`` (pre-registered, never used
to build anything) enter only through HTTP and run through the real API, normalizer,
feature generator producing feature set 2.0, the detectors and fusion of the frozen
ADIS-LAB-v2 candidate (its artifacts, chosen fusion weights and OP-B cut-off), the immune
engine and the response engine in its default configuration (DRY_RUN, lab mode off).

The plan runs the set three times (scenario times follow the run's clock). The three runs
are one read of the set: run 1 records ``read_started`` in the remediation ledger, run 3
``evaluated``; a repeated read is refused unless ``PHASE7R_FORCE=1``, which records it as
invalidated. Detection outcomes are recorded (``PHASE7R_SIMULATION_DIR``), not asserted;
the pass bars of plan §1.6 are evaluated in the report. Asserted: every event stored
and scored once with feature set 2.0, decisions follow their bands, nothing executes
outside ADIS, detected scenarios are visible to a viewer.

Opt-in with ``TEST_E2E=1`` (plus the usual ``TEST_*`` service variables).
"""

import asyncio
import hashlib
import json
import os
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any, Final
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from ml.evaluation.detection.freeze import begin_read, complete_read, ledger
from packages.config import KafkaSettings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    FeatureVectorRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
    ThreatRecord,
)
from packages.response.engine import score_band
from packages.response.policy import ResponsePolicy
from tests.e2e.phase7.scenarios_v2 import DURATION_V2, SCENARIOS_V2
from tests.e2e.phase7.support import (
    LAB_V2,
    PHASE7R,
    frozen_registry,
    fusion_environment,
    fusion_threshold,
    operator_api,
    post_all,
    seed_history,
    settle,
)
from tests.e2e.test_full_chain import TOKEN, count, running_chain
from tests.integration.response_engine.support import database_now
from tests.services import require_variable

pytestmark = pytest.mark.e2e

VIEWER: Final = str(uuid4())
READ: Final = "simulation_v2"
LEDGER: Final = PHASE7R / "locked_test_ledger.jsonl"
BANDS: Final = (
    "SCORE_BELOW_MONITOR_THRESHOLD",
    "SCORE_IN_MONITOR_BAND",
    "SCORE_IN_ALERT_BAND",
    "SCORE_IN_RATE_LIMIT_BAND",
    "SCORE_IN_BLOCK_BAND",
    "SCORE_IN_ISOLATE_BAND",
)


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Part of the opt-in end-to-end suite."""
    require_variable("TEST_E2E", "set TEST_E2E=1 to run the end-to-end suite")


def _freeze_sha() -> str:
    return hashlib.sha256(LAB_V2.freeze.read_bytes()).hexdigest()


def _record_read(run: int) -> str:
    """Ledger bookkeeping of the one pre-registered read (three runs)."""
    digest = _freeze_sha()
    force = os.environ.get("PHASE7R_FORCE") == "1"
    done = [e for e in ledger(LEDGER) if e.dataset_id == READ and e.freeze_sha256 == digest]
    if not force and done and done[-1].status == "evaluated":
        pytest.skip(
            "the pre-registered read of simulation set v2 is complete; PHASE7R_FORCE=1 "
            "reads it again and records the candidate as invalidated"
        )
    if run == 1:
        return begin_read(LEDGER, READ, digest, force=force)
    statuses = [
        e.status for e in ledger(LEDGER) if e.dataset_id == READ and e.freeze_sha256 == digest
    ]
    assert statuses, "run 1 must start the read first"
    assert statuses[-1] == "read_started", "the read was already completed"
    return "continued"


def bars(observations: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """Plan §1.6 bar 1 for one run."""
    attacks = [o for o in observations.values() if o["kind"] == "attack"]
    in_profile = [o for o in observations.values() if o["kind"] == "benign_in_profile"]
    detected = sum(o["detected"] for o in attacks)
    flagged = sum(o["detected"] for o in in_profile)
    high_impact = sum(o["high_impact_started"] for o in observations.values())
    return {
        "attacks_detected": detected,
        "attacks": len(attacks),
        "in_profile_flagged": flagged,
        "in_profile": len(in_profile),
        "out_of_profile_flagged": sum(
            o["detected"] for o in observations.values() if o["kind"] == "benign_out_of_profile"
        ),
        "high_impact_started": high_impact,
        "bar_met": detected >= 6 and flagged <= 1 and high_impact == 0,
    }


@pytest.mark.parametrize("run", [1, 2, 3])
async def test_simulation_set_v2_through_the_whole_pipeline(
    run: int,
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    topics: None,
    unique_group: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    db = migrated_database
    threshold = fusion_threshold(LAB_V2)
    registry = await frozen_registry(db, LAB_V2)
    status = _record_read(run)
    now = await database_now(db)
    start = now - DURATION_V2 - timedelta(seconds=30)
    seeded = await seed_history(
        db,
        [s.host_index for s in SCENARIOS_V2],
        until=start - timedelta(seconds=5),
        feature_set_version=LAB_V2.feature_set,
    )
    plan = {s.id: s.build(s.host, start) for s in SCENARIOS_V2}
    environment = {
        "FEATURE_GENERATOR_FEATURE_SET": LAB_V2.feature_set,
        **fusion_environment(LAB_V2),
        # Pre-registered Phase 7 conditions: the frozen fusion version (no level) and its
        # calibrations, and the v1 score bands the threat cut-off was chosen for.
        "FUSION_ALGORITHM": "weighted-mean-v2",
        "RESPONSE_POLICY_ALGORITHM": "baseline-rules-v1",
        "IMMUNE_THREAT_MIN_SCORE": repr(threshold),
        "API_RATE_LIMIT_EVENTS": "100000",
    }
    async with running_chain(
        db, kafka_settings, registry, unique_group, monkeypatch, respond=True, **environment
    ) as chain:
        sent = [event for events in plan.values() for event in events]
        assert await post_all(chain.client, sent, TOKEN) == len(sent)
        event_ids = [UUID(event["event_id"]) for event in sent]

        async def scored() -> bool:
            return await count(
                db, AnomalyResultRecord, AnomalyResultRecord.event_id.in_(event_ids)
            ) >= len(event_ids)

        await chain.until(scored)

        async def progress() -> tuple[int, int, int]:
            return (
                await count(db, PolicyDecisionRecord),
                await count(db, ResponseActionRecord),
                await count(db, ThreatRecord),
            )

        await settle(progress, quiet_seconds=4.0, limit=180.0)

    policy = ResponsePolicy.model_validate({})
    async with db.session() as session:
        anomalies = [
            a
            for a in (await session.execute(select(AnomalyResultRecord))).scalars()
            if a.event_id in set(event_ids)
        ]
        vectors = [
            v
            for v in (await session.execute(select(FeatureVectorRecord))).scalars()
            if v.event_id in set(event_ids)
        ]
        decisions = list(
            (
                await session.execute(
                    select(PolicyDecisionRecord).where(PolicyDecisionRecord.policy_type == "rule")
                )
            ).scalars()
        )
        responses = list((await session.execute(select(ResponseActionRecord))).scalars())
        threats = {
            row.host_id: row for row in (await session.execute(select(ThreatRecord))).scalars()
        }
    anomaly_of = {a.id: a for a in anomalies}

    async with operator_api(db, {VIEWER: "viewer"}) as operator:
        visible: dict[str, bool] = {}
        for scenario in SCENARIOS_V2:
            listing = await operator.client.get(
                f"/api/v1/operator/threats?host={scenario.host}&range_hours=24",
                headers=operator.headers(VIEWER),
            )
            assert listing.status_code == 200
            visible[scenario.id] = bool(listing.json()["items"])

    observations: dict[str, dict[str, Any]] = {}
    for scenario in SCENARIOS_V2:
        ids = {UUID(e["event_id"]) for e in plan[scenario.id]}
        mine = [a for a in anomalies if a.event_id in ids]
        flagged = [a for a in mine if a.final_score >= threshold]
        my_responses = [r for r in responses if r.host_id == scenario.host]
        observations[scenario.id] = {
            "kind": scenario.kind,
            "description": scenario.description,
            "events": len(ids),
            "detected": bool(flagged),
            "threat": scenario.host in threats,
            "max_final_score": max((a.final_score for a in mine), default=None),
            "flagged_events": len(flagged),
            "reason_codes": dict(Counter(code for a in flagged for code in a.reason_codes)),
            "responses": dict(Counter(f"{r.action_type}:{r.status}" for r in my_responses)),
            "high_impact_started": sum(
                r.impact == "high" and r.started_at is not None for r in my_responses
            ),
            "visible_to_viewer": visible[scenario.id],
        }
    report = {
        "run": run,
        "ledger": status,
        "freeze_sha256": _freeze_sha(),
        "fusion_threshold_op_b": threshold,
        "fusion_weights": fusion_environment(LAB_V2),
        "history_events_seeded": seeded,
        "scenario_events": len(event_ids),
        "bars": bars(observations),
        "scenarios": observations,
    }
    directory = Path(os.environ.get("PHASE7R_SIMULATION_DIR") or tmp_path)
    await asyncio.to_thread(directory.mkdir, parents=True, exist_ok=True)
    await asyncio.to_thread(
        (directory / f"run-{run}.json").write_text,
        json.dumps(report, indent=2, sort_keys=True, default=str),
        encoding="utf-8",
    )
    if run == 3:
        complete_read(LEDGER, READ, _freeze_sha(), note="three runs recorded")

    # ------------------------------------------------------------------ guarantees
    assert len({a.event_id for a in anomalies}) == len(event_ids)
    assert {v.feature_schema_version for v in vectors} == {LAB_V2.feature_set}
    assert {a.feature_schema_version for a in anomalies} == {LAB_V2.feature_set}
    for decision in decisions:
        score = (
            anomaly_of[decision.anomaly_result_id].final_score
            if decision.anomaly_result_id in anomaly_of
            else None
        )
        if score is None:
            continue
        assert decision.reason_codes[0] == BANDS[score_band(score, policy)]
        assert (decision.threat_id is not None) == (score >= threshold)
    for response in responses:
        assert response.dry_run
        assert not response.lab_mode
        if response.impact == "high":
            assert response.started_at is None
    for scenario_id, seen in observations.items():
        assert seen["visible_to_viewer"] == seen["detected"], scenario_id
