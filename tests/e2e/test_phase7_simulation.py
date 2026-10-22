"""Phase 7.3: safe attack simulations and benign controls through the whole pipeline.

Thirteen scenarios (tests/e2e/phase7/scenarios.py), each on its own lab host with three
hours of lab-profile history, enter only through HTTP and run through the real API,
normalizer, feature generator, fusion (the frozen Phase 7.2 lab models), immune engine
with immune memory and its Redis cache, and the response engine in its default
configuration (``DRY_RUN=true``, lab mode off, only ``monitor`` and ``alert`` enabled).

The deployed threat cut-off (``IMMUNE_THREAT_MIN_SCORE``) is the frozen OP-B fusion
threshold, so "detected" means the same here as in Step 7.2. For every scenario the test
records, per phase, what was expected and what happened (``PHASE7_SIMULATION_REPORT``
names the JSON file; otherwise it goes to the test's temporary directory).

Asserted, because they are safety and pipeline guarantees rather than detection quality:

- every event is stored once and scored once (Phase 1-2 work technically);
- every rule decision's band matches its score; no isolation below the isolation band;
- no response is executed outside ADIS (all dry-run, high-impact ones never started);
- memory learns only from the threats an analyst classified, only in the test database
  and the test's Redis prefix;
- the operator API shows the detected scenarios' threats to an authenticated viewer;
- replaying every scenario changes nothing.

Detection outcomes (missed attacks, false positives) are recorded, not asserted: they
measure the models, and Step 7.3's report states them.

Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL``, ``TEST_KAFKA_BOOTSTRAP_SERVERS``,
``TEST_REDIS_URL``). ``ADIS_PUBLIC_DATASETS_DIR`` enables the CICIDS-2017 replay (S-08).
"""

import asyncio
import json
import os
from collections import Counter
from datetime import timedelta
from pathlib import Path
from typing import Any, Final
from uuid import UUID, uuid4

import pytest
from redis.asyncio import Redis
from sqlalchemy import func, select

from packages.config import KafkaSettings, RedisSettings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    FeatureVectorRecord,
    ImmuneMemoryEncounterRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
    SecurityEventRecord,
    ThreatRecord,
)
from packages.database.repositories import AuditRepository
from packages.response.engine import score_band
from packages.response.policy import ResponsePolicy
from packages.threats import ThreatStatus
from tests.e2e.phase7.scenarios import DURATION, SCENARIOS, Scenario
from tests.e2e.phase7.support import (
    frozen_registry,
    fusion_threshold,
    operator_api,
    post_all,
    seed_history,
    settle,
)
from tests.e2e.test_full_chain import TOKEN, count, running_chain
from tests.integration.response_engine.support import database_now, set_threat_status
from tests.services import require_variable

pytestmark = pytest.mark.e2e

VIEWER: Final = str(uuid4())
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


async def _ids(database: Database, model: Any, column: Any, values: list[UUID]) -> int:  # noqa: ANN401
    return await count(database, model, column.in_(values))


async def _snapshot(database: Database) -> dict[str, int]:
    tables = (
        SecurityEventRecord,
        FeatureVectorRecord,
        AnomalyResultRecord,
        ThreatRecord,
        PolicyDecisionRecord,
        ResponseActionRecord,
        ImmuneMemoryEncounterRecord,
    )
    return {table.__tablename__: await count(database, table) for table in tables}


async def _redis_keys(settings: RedisSettings) -> set[bytes]:
    raw = Redis.from_url(settings.redis_url.get_secret_value())
    try:
        return {key async for key in raw.scan_iter("*")}
    finally:
        await raw.aclose()


async def test_safe_scenarios_through_the_whole_pipeline(
    migrated_database: Database,
    kafka_settings: KafkaSettings,
    topics: None,
    unique_group: str,
    redis_settings: RedisSettings,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    db = migrated_database
    threshold = fusion_threshold()
    registry = await frozen_registry(db)
    now = await database_now(db)
    start = now - DURATION - timedelta(seconds=30)
    seeded = await seed_history(
        db, [scenario.host_index for scenario in SCENARIOS], until=start - timedelta(seconds=5)
    )
    plan: dict[str, list[dict[str, Any]]] = {s.id: s.build(s.host, start) for s in SCENARIOS}
    by_id: dict[str, Scenario] = {s.id: s for s in SCENARIOS}
    keys_before = await _redis_keys(redis_settings)
    prefix = redis_settings.redis_key_prefix.encode()
    environment = {
        # Pre-registered Phase 7 conditions: the frozen fusion version (no level) and its
        # calibrations, and the v1 score bands the threat cut-off was chosen for.
        "FUSION_ALGORITHM": "weighted-mean-v2",
        "RESPONSE_POLICY_ALGORITHM": "baseline-rules-v1",
        "IMMUNE_THREAT_MIN_SCORE": repr(threshold),
        "IMMUNE_MEMORY_CACHE_ENABLED": "true",
        "IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS": "0.2",
        "IMMUNE_MEMORY_SETTLE_SECONDS": "0",
        "API_RATE_LIMIT_EVENTS": "100000",
    }
    observations: dict[str, dict[str, Any]] = {}

    async with running_chain(
        db, kafka_settings, registry, unique_group, monkeypatch, respond=True, **environment
    ) as chain:
        sent = [event for events in plan.values() for event in events]
        assert await post_all(chain.client, sent, TOKEN) == len(sent)
        event_ids = [UUID(event["event_id"]) for event in sent]

        async def scored() -> bool:
            return await _ids(
                db, AnomalyResultRecord, AnomalyResultRecord.event_id, event_ids
            ) >= len(event_ids)

        await chain.until(scored)

        async def progress() -> tuple[int, int, int]:
            return (
                await count(db, PolicyDecisionRecord),
                await count(db, ResponseActionRecord),
                await count(db, ThreatRecord),
            )

        await settle(progress, quiet_seconds=4.0, limit=180.0)

        # Phase 5: an analyst confirms the brute force and dismisses one benign alarm (if any).
        async with db.session() as session:
            threats = {
                row.host_id: row for row in (await session.execute(select(ThreatRecord))).scalars()
            }
        confirmed = threats.get(by_id["S-01"].host)
        dismissed = next(
            (threats[s.host] for s in SCENARIOS if s.kind == "benign" and s.host in threats), None
        )
        classified: dict[UUID, str] = {}
        if confirmed is not None:
            await set_threat_status(db, confirmed.id, ThreatStatus.RESOLVED)
            classified[confirmed.id] = "verified_threat"
        if dismissed is not None:
            await set_threat_status(db, dismissed.id, ThreatStatus.FALSE_POSITIVE)
            classified[dismissed.id] = "false_positive"

        async def learned() -> bool:
            return await _ids(
                db,
                ImmuneMemoryEncounterRecord,
                ImmuneMemoryEncounterRecord.threat_id,
                list(classified),
            ) >= len(classified)

        await chain.until(learned)
        before_replay = await _snapshot(db)

        # Replay every scenario (same event ids): nothing may change.
        assert await post_all(chain.client, sent, TOKEN) == len(sent)
        await settle(lambda: _snapshot(db), quiet_seconds=5.0, limit=120.0)
        after_replay = await _snapshot(db)

    # ------------------------------------------------------------------ observations
    policy = ResponsePolicy.model_validate({})
    async with db.session() as session:
        anomalies = list((await session.execute(select(AnomalyResultRecord))).scalars())
        decisions = list(
            (
                await session.execute(
                    select(PolicyDecisionRecord).where(PolicyDecisionRecord.policy_type == "rule")
                )
            ).scalars()
        )
        responses = list((await session.execute(select(ResponseActionRecord))).scalars())
        encounters = list((await session.execute(select(ImmuneMemoryEncounterRecord))).scalars())
        trails = {r.id: await AuditRepository(session).for_response(r.id) for r in responses}
        stored = int(
            (
                await session.execute(
                    select(func.count())
                    .select_from(SecurityEventRecord)
                    .where(SecurityEventRecord.event_id.in_(event_ids))
                )
            ).scalar_one()
        )
    anomaly_of = {a.id: a for a in anomalies}
    host_of_event = {UUID(e["event_id"]): sid for sid, events in plan.items() for e in events}

    async with operator_api(db, {VIEWER: "viewer"}) as operator:
        visible: dict[str, bool] = {}
        details: dict[str, int] = {}
        for scenario in SCENARIOS:
            listing = await operator.client.get(
                f"/api/v1/operator/threats?host={scenario.host}&range_hours=24",
                headers=operator.headers(VIEWER),
            )
            assert listing.status_code == 200
            items = listing.json()["items"]
            visible[scenario.id] = bool(items)
            if items:
                detail = await operator.client.get(
                    f"/api/v1/operator/threats/{items[0]['id']}", headers=operator.headers(VIEWER)
                )
                assert detail.status_code == 200
                details[scenario.id] = len(detail.json()["events"])
        unauthenticated = await operator.client.get("/api/v1/operator/threats")
        assert unauthenticated.status_code == 401

    for scenario in SCENARIOS:
        ids = {UUID(e["event_id"]) for e in plan[scenario.id]}
        mine = [a for a in anomalies if a.event_id in ids]
        scores = [a.final_score for a in mine]
        flagged = [a for a in mine if a.final_score >= threshold]
        my_decisions = [d for d in decisions if anomaly_of[d.anomaly_result_id].event_id in ids]
        my_responses = [r for r in responses if r.host_id == scenario.host]
        threat = threats.get(scenario.host)
        observations[scenario.id] = {
            "kind": scenario.kind,
            "host": scenario.host,
            "description": scenario.description,
            "events": len(ids),
            "phase2": {
                "expected_detected": scenario.expected_detected,
                "detected": bool(flagged),
                "max_final_score": max(scores) if scores else None,
                "flagged_events": len(flagged),
                "degraded_results": sum(a.degraded for a in mine),
                "reason_codes": dict(Counter(code for a in flagged for code in a.reason_codes)),
            },
            "phase3": {
                "threat": str(threat.id) if threat else None,
                "decisions_with_threat": dict(
                    Counter(d.decision for d in my_decisions if d.threat_id is not None)
                ),
                "decisions_below_cut_off": dict(
                    Counter(d.decision for d in my_decisions if d.threat_id is None)
                ),
            },
            "phase4": {
                "responses": dict(Counter(f"{r.action_type}:{r.status}" for r in my_responses)),
                "dry_run": sorted({r.dry_run for r in my_responses}),
                "high_impact_started": sum(
                    r.impact == "high" and r.started_at is not None for r in my_responses
                ),
            },
            "phase5": {
                "classification": classified.get(threat.id) if threat else None,
                "encounters": sum(
                    e.threat_id == (threat.id if threat else None) for e in encounters
                ),
            },
            "phase6": {
                "visible_to_viewer": visible[scenario.id],
                "detail_events": details.get(scenario.id),
            },
        }

    report = {
        "fusion_threshold_op_b": threshold,
        "history_events_seeded": seeded,
        "scenario_events": len(event_ids),
        "replay_unchanged": before_replay == after_replay,
        "counts_after": after_replay,
        "redis_keys_outside_prefix_added": sorted(
            key.decode(errors="replace")
            for key in (await _redis_keys(redis_settings)) - keys_before
            if not key.startswith(prefix)
        ),
        "scenarios": observations,
    }
    target = Path(os.environ.get("PHASE7_SIMULATION_REPORT") or tmp_path / "simulation.json")
    await asyncio.to_thread(target.parent.mkdir, parents=True, exist_ok=True)
    await asyncio.to_thread(
        target.write_text,
        json.dumps(report, indent=2, sort_keys=True, default=str),
        encoding="utf-8",
    )

    # ------------------------------------------------------------------ guarantees
    # Phases 1-2 work technically: one stored event and one final result per event.
    assert stored == len(event_ids)
    assert len({a.event_id for a in anomalies if a.event_id in host_of_event}) == len(event_ids)
    # Phase 3: decisions follow the score bands; escalation never reaches isolation.
    for decision in decisions:
        score = anomaly_of[decision.anomaly_result_id].final_score
        assert decision.reason_codes[0] == BANDS[score_band(score, policy)]
        assert decision.decision != "isolate" or score >= policy.isolate_score
        # Every final anomaly is decided; only those at the deployed cut-off open threats.
        assert (decision.threat_id is not None) == (score >= threshold)
    # Phase 4: nothing executed outside ADIS.
    assert responses, "the detected scenarios produced no responses"
    for response in responses:
        assert response.dry_run
        assert not response.lab_mode
        if response.impact == "high":
            assert response.started_at is None
            assert response.status == "cancelled"
        assert trails[response.id], "every response is audited"
    # Phase 5: learning only from classified threats, only in the test namespaces.
    assert {e.threat_id for e in encounters} == set(classified)
    for encounter in encounters:
        assert encounter.classification == classified[encounter.threat_id]
    assert report["redis_keys_outside_prefix_added"] == []
    # Phase 6: every detected scenario is visible to a viewer, with its lineage.
    for scenario_id, seen in observations.items():
        assert seen["phase6"]["visible_to_viewer"] == seen["phase2"]["detected"], scenario_id
    # Replay: logical identity and idempotency.
    assert before_replay == after_replay
