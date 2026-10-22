"""Phase 7.6: the complete ADIS loop with the frozen Phase 7.2 models, measured.

Security telemetry enters only through HTTP and flows through Phase 1 ingestion, the
canonical event, Phase 2 feature vectors, Isolation Forest, Autoencoder and statistical
detector (the frozen lab candidate), fusion, the final anomaly, Phase 3 threat and rule
recommendation (shadow DQN when configured), Phase 4 lab response with a human approval
given through the Phase 6 operator API, verification, the analyst's resolution, Phase 5
fingerprint and memory, a later incident of the same behavior, the memory lookup, the new
policy context, Phase 4 safety applied again, and Phase 6 visibility of all of it.

Four brute-force incidents (36 failed logins in 36 seconds) hit one lab host, seven
minutes apart. The lab is the simulated controller in a temporary file; ``DRY_RUN=false``
and lab mode apply to that one allowlisted lab host only. The approved detection
calibration is the frozen OP-C (``cp-fpr-v1``) of Step 7.2.

MTTD and MTTR follow docs/PHASE_7_EVALUATION_PLAN.md §4.3 exactly:

- MTTD = ``anomaly_results.created_at`` of the incident's first final result at or above
  the deployed threat cut-off, minus ``security_events.received_at`` of its first event;
- MTTR = ``response_actions.completed_at`` of its first successful response, minus the
  same ``received_at``. The human approval here is given by the test as soon as the response
  waits, so MTTR measures system latency plus a near-zero approval delay.

The measurements go to ``PHASE7_FINAL_REPORT`` (or the test's temporary directory).
Opt-in with ``TEST_E2E=1`` (plus ``TEST_DATABASE_URL``, ``TEST_KAFKA_BOOTSTRAP_SERVERS``,
``TEST_REDIS_URL``).
"""

import asyncio
import json
import os
from datetime import datetime, timedelta
from functools import partial
from pathlib import Path
from typing import Any, Final
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from apps.response_engine.lab import SimulatedLabController
from ml.datasets.lab_scenarios import lab_host
from packages.config import KafkaSettings, RedisSettings
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    ImmuneMemoryEncounterRecord,
    PolicyDecisionRecord,
    ResponseActionRecord,
    SecurityEventRecord,
)
from packages.database.repositories import ImmuneMemoryRepository
from packages.threats import ThreatStatus
from tests.e2e.phase7.scenarios import address, login
from tests.e2e.phase7.support import (
    Operator,
    approve_frozen_calibration,
    frozen_registry,
    fusion_threshold,
    operator_api,
    post_all,
    seed_history,
    settle,
)
from tests.e2e.test_full_chain import TOKEN, Chain, running_chain
from tests.integration.response_engine.support import database_now, set_threat_status
from tests.services import require_variable

pytestmark = pytest.mark.e2e

HOST_INDEX: Final = 51
HOST: Final = lab_host(HOST_INDEX)
CLIENT: Final = "agent-full-chain"
ANALYST: Final = str(uuid4())
ADMIN: Final = str(uuid4())
VIEWER: Final = str(uuid4())
ROLES: Final = {ANALYST: "analyst", ADMIN: "admin", VIEWER: "viewer"}
REASON: Final = {"reason": "Lab containment reviewed against the runbook"}


@pytest.fixture(autouse=True)
def opted_in() -> None:
    """Part of the opt-in end-to-end suite."""
    require_variable("TEST_E2E", "set TEST_E2E=1 to run the end-to-end suite")


def burst(start: datetime) -> list[dict[str, Any]]:
    """36 failed root logins from one documentation address, one a second."""
    return [
        login(
            HOST,
            start + timedelta(seconds=index),
            user="root",
            success=False,
            src="203.0.113.50",
            dst=address(HOST_INDEX),
        )
        for index in range(36)
    ]


async def rows(database: Database, statement: Any) -> list[Any]:  # noqa: ANN401
    """Every row of ``statement``."""
    async with database.session() as session:
        return list((await session.execute(statement)).scalars())


async def first_detection(
    database: Database, ids: list[UUID], threshold: float
) -> AnomalyResultRecord | None:
    """The incident's earliest final result at or above the deployed cut-off."""
    found: list[AnomalyResultRecord] = await rows(
        database,
        select(AnomalyResultRecord)
        .where(AnomalyResultRecord.event_id.in_(ids), AnomalyResultRecord.final_score >= threshold)
        .order_by(AnomalyResultRecord.created_at),
    )
    return found[0] if found else None


async def incident(chain: Chain, start: datetime, threshold: float) -> dict[str, Any]:
    """Post one burst and wait for its first detection and rule decision."""
    events = burst(start)
    ids = [UUID(event["event_id"]) for event in events]
    assert await post_all(chain.client, events, TOKEN) == len(events)
    db = chain.database

    async def detected() -> bool:
        return await first_detection(db, ids, threshold) is not None

    await chain.until(detected)
    anomaly = await first_detection(db, ids, threshold)
    assert anomaly is not None

    async def decided() -> PolicyDecisionRecord | None:
        found = await rows(
            db,
            select(PolicyDecisionRecord).where(
                PolicyDecisionRecord.anomaly_result_id == anomaly.id,
                PolicyDecisionRecord.policy_type == "rule",
            ),
        )
        return found[0] if found else None

    async def has_decision() -> bool:
        return await decided() is not None

    await chain.until(has_decision)
    decision = await decided()
    assert decision is not None
    assert decision.threat_id is not None
    threat = decision.threat_id

    # The rest of the burst joins the threat: wait until every event is scored and the
    # threat's decisions and responses stop changing, so the operator acts on all of them.
    async def all_scored() -> bool:
        scored = await rows(
            db, select(AnomalyResultRecord.id).where(AnomalyResultRecord.event_id.in_(ids))
        )
        return len(scored) == len(ids)

    await chain.until(all_scored)

    async def progress() -> tuple[int, int]:
        decisions = await rows(
            db,
            select(PolicyDecisionRecord.id).where(
                PolicyDecisionRecord.threat_id == threat, PolicyDecisionRecord.policy_type == "rule"
            ),
        )
        return len(decisions), len(await responses_of(db, threat))

    await settle(progress, quiet_seconds=3.0, limit=120.0)
    return {"ids": ids, "anomaly": anomaly, "decision": decision, "events": events}


async def responses_of(database: Database, threat: UUID) -> list[ResponseActionRecord]:
    """The responses of a threat, oldest first."""
    return await rows(
        database,
        select(ResponseActionRecord)
        .where(ResponseActionRecord.threat_id == threat)
        .order_by(ResponseActionRecord.created_at, ResponseActionRecord.id),
    )


async def received_at(database: Database, ids: list[UUID]) -> datetime:
    """When ADIS received the incident's first event."""
    times = await rows(
        database,
        select(SecurityEventRecord.received_at)
        .where(SecurityEventRecord.event_id.in_(ids))
        .order_by(SecurityEventRecord.received_at)
        .limit(1),
    )
    first: datetime = times[0]
    return first


async def learned(database: Database, threat: UUID) -> bool:
    """Whether memory holds an encounter learned from ``threat``."""
    return bool(
        await rows(
            database,
            select(ImmuneMemoryEncounterRecord).where(
                ImmuneMemoryEncounterRecord.threat_id == threat
            ),
        )
    )


async def contain(
    chain: Chain, operator: Operator, threat: UUID
) -> tuple[list[ResponseActionRecord], ResponseActionRecord | None, datetime | None, str | None]:
    """Approve the threat's first waiting containment, then roll it back, over HTTP.

    Asserts that nothing high-impact started before a human approved it and that a viewer
    can neither approve nor roll back. Returns the threat's responses, the approved one,
    when it completed successfully (before the rollback) and its final status.
    """
    db = chain.database

    async def actionable() -> bool:
        return any(
            r.status in ("pending_approval", "successful", "cancelled")
            for r in await responses_of(db, threat)
        )

    await chain.until(actionable)
    await asyncio.sleep(1.0)
    responses = await responses_of(db, threat)
    for response in responses:
        if response.impact == "high":
            assert response.started_at is None or response.approved_by is not None
    waiting = [r for r in responses if r.status == "pending_approval"]
    if not waiting:
        return responses, None, None, None
    approved = waiting[0]
    url = f"/api/v1/operator/responses/{approved.id}"
    refused = await operator.client.post(
        f"{url}/approve", headers=operator.headers(VIEWER), json=REASON
    )
    assert refused.status_code == 403
    approver = ADMIN if approved.action_type == "isolate" else ANALYST
    accepted = await operator.client.post(
        f"{url}/approve", headers=operator.headers(approver), json=REASON
    )
    assert accepted.status_code == 200, accepted.text

    async def status() -> str:
        current = [r for r in await responses_of(db, threat) if r.id == approved.id]
        return current[0].status

    async def finished() -> bool:
        return await status() in ("successful", "failed", "cancelled")

    await chain.until(finished)
    done = next(r for r in await responses_of(db, threat) if r.id == approved.id)
    completed = done.completed_at if done.status == "successful" else None
    if done.status == "successful":
        # Rollback is a Phase 4 command too: the viewer cannot, the analyst can.
        denied = await operator.client.post(
            f"{url}/rollback", headers=operator.headers(VIEWER), json=REASON
        )
        assert denied.status_code == 403
        requested = await operator.client.post(
            f"{url}/rollback", headers=operator.headers(ANALYST), json=REASON
        )
        assert requested.status_code == 200, requested.text

        async def rolled_back() -> bool:
            return await status() in ("rolled_back", "rollback_failed")

        await chain.until(rolled_back)
    # One response exists per anomaly (audit ADIS-P7-005): the analyst rejects the
    # redundant containments still waiting, or memory would wait for their expiry.
    for redundant in await responses_of(db, threat):
        if redundant.status == "pending_approval":
            rejected = await operator.client.post(
                f"/api/v1/operator/responses/{redundant.id}/reject",
                headers=operator.headers(ANALYST),
                json=REASON,
            )
            assert rejected.status_code == 200, rejected.text
    return await responses_of(db, threat), approved, completed, await status()


async def test_the_complete_loop_with_the_frozen_models(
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
    starts = [now - timedelta(minutes=minutes) for minutes in (26, 19, 12, 5)]
    await seed_history(db, [HOST_INDEX], until=starts[0] - timedelta(minutes=8))
    lab_state = tmp_path / "lab-state.json"
    environment = {
        "API_INGEST_CLIENT_HOSTS": f"{CLIENT}={HOST}",
        "API_RATE_LIMIT_EVENTS": "100000",
        # Pre-registered Phase 7 conditions: the frozen fusion version (no level) and its
        # calibrations, and the v1 score bands the threat cut-off was chosen for.
        "FUSION_ALGORITHM": "weighted-mean-v2",
        "RESPONSE_POLICY_ALGORITHM": "baseline-rules-v1",
        "IMMUNE_THREAT_MIN_SCORE": repr(threshold),
        "IMMUNE_CALIBRATION_CACHE_SECONDS": "0",
        "IMMUNE_MEMORY_CACHE_ENABLED": "true",
        "IMMUNE_MEMORY_LEARN_INTERVAL_SECONDS": "0.2",
        "IMMUNE_MEMORY_SETTLE_SECONDS": "0",
        "DRY_RUN": "false",
        "RESPONSE_LAB_MODE": "true",
        "RESPONSE_LAB_TARGETS": HOST,
        "RESPONSE_LAB_STATE_PATH": str(lab_state),
        "RESPONSE_ENABLED_ACTIONS": "monitor,alert,rate_limit,block",
        "RESPONSE_OPERATORS": json.dumps(ROLES),
    }
    measured: list[dict[str, Any]] = []
    async with (
        running_chain(
            db, kafka_settings, registry, unique_group, monkeypatch, respond=True, **environment
        ) as chain,
        operator_api(db, ROLES) as operator,
    ):
        for number, start in enumerate(starts, start=1):
            seen = await incident(chain, start, threshold)
            decision: PolicyDecisionRecord = seen["decision"]
            if number == 1:
                await approve_frozen_calibration(db, seen["anomaly"].id)
            threat = decision.threat_id
            assert threat is not None
            responses, approved, contained_at, final_status = await contain(chain, operator, threat)
            # Phase 5: the analyst resolves; memory learns from the verified outcome.
            await set_threat_status(db, threat, ThreatStatus.RESOLVED)
            await chain.until(partial(learned, db, threat))
            first_received = await received_at(db, seen["ids"])
            safe_done = [
                r.completed_at
                for r in responses
                if r.impact != "high" and r.status == "successful" and r.completed_at
            ]
            completed = min([*safe_done, *([contained_at] if contained_at else [])], default=None)
            measured.append(
                {
                    "incident": number,
                    "threat_id": str(threat),
                    "decision": decision.decision,
                    "reason_codes": decision.reason_codes,
                    "memory": decision.state.get("memory"),
                    "first_detection_score": seen["anomaly"].final_score,
                    "responses": [f"{r.action_type}:{r.status}" for r in responses],
                    "approved": f"{approved.action_type}" if approved else None,
                    "approved_final_status": final_status,
                    "time_to_containment_seconds": (contained_at - first_received).total_seconds()
                    if contained_at
                    else None,
                    "mttd_seconds": (seen["anomaly"].created_at - first_received).total_seconds(),
                    "mttr_seconds": (completed - first_received).total_seconds()
                    if completed
                    else None,
                }
            )

        # Phase 6: everything is visible to a viewer through the operator API.
        visibility: dict[str, Any] = {}
        for route in ("threats?range_hours=24", "responses", "audit", "events", "memory"):
            reply = await operator.client.get(
                f"/api/v1/operator/{route}", headers=operator.headers(VIEWER)
            )
            assert reply.status_code == 200, route
            visibility[route] = len(reply.json()["items"])
        detail = await operator.client.get(
            f"/api/v1/operator/threats/{measured[-1]['threat_id']}",
            headers=operator.headers(VIEWER),
        )
        assert detail.status_code == 200
        visibility["last_threat_detail"] = {
            key: len(detail.json()[key]) for key in ("events", "anomalies", "responses")
        }

    lab = dict(
        (await SimulatedLabController([HOST], state_path=lab_state).describe(HOST)).summary()
    )
    fingerprints = []
    async with db.session() as session:
        for item in measured:
            stored = await ImmuneMemoryRepository(session).fingerprint(UUID(item["threat_id"]))
            fingerprints.append(stored.fingerprint.value if stored else None)
    report = {
        "fusion_threshold_op_b": threshold,
        "incidents": measured,
        "fingerprints": fingerprints,
        "lab_summary": lab,
        "operator_api_visibility": visibility,
        "mttd_seconds_mean": sum(i["mttd_seconds"] for i in measured) / len(measured),
        "mttr_seconds_mean": (
            sum(i["mttr_seconds"] for i in measured if i["mttr_seconds"] is not None)
            / max(1, sum(i["mttr_seconds"] is not None for i in measured))
        ),
    }
    target = Path(os.environ.get("PHASE7_FINAL_REPORT") or tmp_path / "final.json")
    await asyncio.to_thread(target.parent.mkdir, parents=True, exist_ok=True)
    await asyncio.to_thread(
        target.write_text,
        json.dumps(report, indent=2, sort_keys=True, default=str),
        encoding="utf-8",
    )

    # The loop closed: one behavior, learned twice, then recognized.
    # Recognition needs two verified encounters of the same fingerprint. The fingerprint is
    # taken at the opening anomaly, whose activity level depends on the host's baseline (an
    # earlier incident in it delays the crossing), so the first incident may differ: the
    # report records them (audit ADIS-P7-018).
    assert all(fingerprints)
    assert fingerprints[-1] == fingerprints[-2] == fingerprints[-3]
    assert measured[0]["memory"]["recognition"] == "no_memory"
    assert measured[-1]["memory"]["recognition"] == "recognized"
    assert "IMMUNE_MEMORY_RECOGNIZED" in measured[-1]["reason_codes"]
    # Something was contained in the lab after approval and rolled back on request (the lab
    # holds no control afterwards), and every MTTD is measured.
    assert any(item["approved_final_status"] == "rolled_back" for item in measured)
    assert lab["controls"] == 0
    assert all(item["mttd_seconds"] > 0 for item in measured)
