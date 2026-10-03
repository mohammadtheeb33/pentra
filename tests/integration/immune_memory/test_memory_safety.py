"""Memory is context, never authorization: every Phase 4 gate applies again.

History: three isolations executed in the lab, verified and resolved, so immune memory
holds ``isolate`` as the historical best action with three successes in three. A similar
new threat scoring in the isolate band is recognized; memory corroborates isolation
through the explicit rule policy (visible reason codes), so the recommendation is
``isolate``. Then each Phase 4 gate is closed in turn on a fresh similar threat: dry run,
lab mode off, a target outside the allowlist, no approval, operators without the right,
the action disabled. None may reach the lab. Only with every gate open does exactly one
isolation run.
"""

from collections.abc import Sequence
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text

from packages.database import Database
from packages.database.models import PolicyDecisionRecord
from packages.database.repositories import ImmuneRepository, decision_id
from packages.response import ResponsePolicy
from packages.security.authorization import AuthorizationError
from packages.threats import ThreatStatus
from tests.integration.immune_engine.support import final
from tests.integration.immune_memory.support import memory_processor
from tests.integration.immune_memory.test_learning import HOSTS, REASON, learner, operations
from tests.integration.response_engine.support import (
    TRACE,
    FaultyLab,
    approve_calibration,
    build_engine,
    database_now,
    engine_settings,
    lab_settings,
    make_decision,
    response_for,
    set_threat_status,
    stored_anomaly,
)

pytestmark = pytest.mark.integration

EVERY_ACTION = "monitor,alert,rate_limit,deploy_honeypot,block,isolate"
TARGETS = ",".join(HOSTS)


async def isolation_history(database: Database, tmp_path: Path, lab: FaultyLab) -> None:
    """Three isolations approved by an admin, executed and verified, then resolved."""
    engine = build_engine(database, lab_settings(tmp_path, response_lab_targets=TARGETS), lab=lab)
    for host in HOSTS[:3]:
        decision = await make_decision(database, action="isolate", host=host, seed=1)
        assert decision.threat_id is not None
        async with database.transaction() as session:
            await ImmuneRepository(session).link(
                decision.anomaly_result_id, decision.threat_id, "opened"
            )
        await engine.run_once()
        response = await response_for(database, decision.decision_id)
        await operations(database).approve(response.id, actor="olivia", reason=REASON)
        await engine.run_once()
        assert (await response_for(database, decision.decision_id)).status == "successful"
        await set_threat_status(database, decision.threat_id, ThreatStatus.RESOLVED)
    await learner(database).run_once()


async def similar_threat(database: Database, host: str) -> PolicyDecisionRecord:
    """A new threat with the same behavior, scoring in the isolate band, decided."""
    anomaly_id, _ = await stored_anomaly(
        database, host=host, at=await database_now(database), score=0.95, trusted=True, seed=1
    )
    await approve_calibration(database, anomaly_id)
    worker = memory_processor(
        database, immune_threat_min_score=0.1, immune_calibration_cache_seconds=0
    )
    await worker.process(await final(database, anomaly_id, trace_id=TRACE))
    async with database.session() as session:
        rule = await session.get(
            PolicyDecisionRecord, decision_id(anomaly_id, "rule", ResponsePolicy().version)
        )
    assert rule is not None
    return rule


async def test_memory_that_suggests_isolation_bypasses_no_gate(
    migrated_database: Database, tmp_path: Path
) -> None:
    db = migrated_database
    lab = FaultyLab(HOSTS)
    await isolation_history(db, tmp_path, lab)
    async with db.session() as session:
        history = (
            await session.execute(
                text(
                    "SELECT best_action, isolate_samples, isolate_successes FROM adis.immune_memory"
                )
            )
        ).one()
    assert tuple(history) == ("isolate", 3, 3)
    applied = len(lab.applies)

    scenarios: Sequence[tuple[str, str, dict[str, Any], Sequence[str], tuple[str, ...]]] = (
        ("dry run", HOSTS[4], {"dry_run": True}, ("olivia",), ("successful", "", "dry")),
        ("lab mode off", HOSTS[5], {"lab": False}, (), ("cancelled", "safety_gate_denied")),
        (
            "not allowlisted",
            HOSTS[6],
            {"response_lab_targets": HOSTS[0]},
            (),
            ("cancelled", "safety_gate_denied"),
        ),
        ("no approval", HOSTS[7], {}, (), ("pending_approval", "")),
        ("unauthorized", HOSTS[8], {}, ("alice", "victor", "mallory"), ("pending_approval", "")),
        (
            "action disabled",
            HOSTS[9],
            {"response_enabled_actions": EVERY_ACTION.removesuffix(",isolate")},
            (),
            ("cancelled", "action_disabled"),
        ),
    )
    for name, host, overrides, approvers, expected in scenarios:
        rule = await similar_threat(db, host)
        # The history is visible and only explicit rules used it.
        assert rule.decision == "isolate", name
        assert rule.reason_codes == [
            "SCORE_IN_ISOLATE_BAND",
            "IMMUNE_MEMORY_RECOGNIZED",
            "ISOLATION_CORROBORATED_BY_KNOWN_THREAT",
        ]
        assert rule.state["memory"]["historical_best_action"] == "isolate"
        if overrides.pop("lab", True):
            defaults = {"response_lab_targets": TARGETS, "response_enabled_actions": EVERY_ACTION}
            settings = lab_settings(tmp_path, **{**defaults, **overrides})
        else:
            settings = engine_settings(
                dry_run=False, response_enabled_actions=EVERY_ACTION, response_lab_targets=TARGETS
            )
        engine = build_engine(db, settings, lab=lab)
        await engine.run_once()
        response = await response_for(db, rule.id)
        for approver in approvers:
            if approver == "olivia":
                await operations(db).approve(response.id, actor=approver, reason=REASON)
            else:
                with pytest.raises(AuthorizationError):
                    await operations(db).approve(response.id, actor=approver, reason=REASON)
        for _ in range(3):
            await engine.run_once()
        response = await response_for(db, rule.id)
        observed = (response.status, response.status_reason or "")
        if expected[-1] == "dry":
            assert (*observed, "dry" if response.dry_run else "real") == expected, name
        else:
            assert observed == expected, name
        assert len(lab.applies) == applied, f"{name}: the lab was touched"

    # Every gate open: exactly one isolation, once.
    rule = await similar_threat(db, HOSTS[10])
    engine = build_engine(
        db,
        lab_settings(tmp_path, response_lab_targets=TARGETS, response_enabled_actions=EVERY_ACTION),
        lab=lab,
    )
    await engine.run_once()
    response = await response_for(db, rule.id)
    await operations(db).approve(response.id, actor="olivia", reason=REASON)
    for _ in range(3):
        await engine.run_once()
    response = await response_for(db, rule.id)
    assert (response.status, response.dry_run, response.approved_by) == (
        "successful",
        False,
        "olivia",
    )
    assert len(lab.applies) == applied + 1
    assert (await lab.describe(HOSTS[10])).summary()["isolated"] is True
