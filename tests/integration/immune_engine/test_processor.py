"""The Phase 3 processor on real PostgreSQL: threats, recommendations, idempotency, lineage."""

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError

from apps.immune_engine.processor import (
    AnomalyMismatchError,
    AnomalyNotStoredError,
    LoadedDQN,
    Outcome,
)
from packages.database import Database
from packages.database.models import (
    AnomalyResultRecord,
    FeatureVectorRecord,
    PolicyDecisionRecord,
    SecurityEventRecord,
    ThreatAnomalyRecord,
    ThreatEventRecord,
    ThreatRecord,
)
from packages.database.repositories import ThreatRepository
from packages.fusion.contracts import contribution
from packages.fusion.engine import fuse
from packages.fusion.levels import LevelThresholds
from packages.immune.intake import FinalAnomaly
from packages.response import Decision, ResponsePolicy
from packages.threats import ThreatStatus, ThreatUpdate
from tests.integration.immune_engine.support import (
    always,
    count,
    decisions,
    final,
    links,
    processor,
    registered_dqn,
    stored,
    threat,
)
from tests.unit.fusion.helpers import policy as fusion_policy
from tests.unit.fusion.helpers import results, version

pytestmark = pytest.mark.integration
NOW = datetime(2026, 9, 27, 12, 0, tzinfo=UTC)


def threat_of(outcome: Outcome) -> UUID:
    """The outcome's threat, which the test expects to exist."""
    assert outcome.threat_id is not None
    return outcome.threat_id


# ------------------------------------------------------------------ low and high anomalies


async def test_a_low_anomaly_gets_a_low_impact_recommendation_and_no_threat(
    migrated_database: Database,
) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.35)

    outcome = await processor(migrated_database).process(
        await final(migrated_database, anomaly.anomaly_id)
    )

    assert outcome.threat_id is None
    assert outcome.relation is None
    assert outcome.rule_decision == "monitor"
    [decision] = await decisions(migrated_database, anomaly.anomaly_id)
    assert decision.threat_id is None
    assert decision.policy_type == "rule"
    assert decision.role == "authoritative"
    assert decision.execution == "recommendation_only"
    assert decision.policy_version == ResponsePolicy().version
    assert decision.reason_codes == ["SCORE_IN_MONITOR_BAND"]
    assert await count(migrated_database, ThreatRecord) == 0


async def test_a_high_anomaly_opens_a_threat_with_a_traceable_recommendation(
    migrated_database: Database,
) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.85)
    accepted = await final(migrated_database, anomaly.anomaly_id, trace_id="e" * 32)

    outcome = await processor(migrated_database).process(accepted)

    assert outcome.relation == "opened"
    assert outcome.rule_decision == "block"
    opened = await threat(migrated_database, threat_of(outcome))
    assert opened.host_id == "h1"
    assert opened.first_event_id == anomaly.event_id
    assert opened.severity == "critical"
    assert opened.anomaly_score == pytest.approx(0.85)
    assert opened.confidence == 1.0
    assert opened.metadata_json["anomaly_result_id"] == str(anomaly.anomaly_id)
    [decision] = await decisions(migrated_database, anomaly.anomaly_id)
    assert decision.threat_id == outcome.threat_id
    assert decision.decision == "block"
    assert decision.disruptive is True
    assert decision.trace_id == "e" * 32
    assert decision.state_version == "rule-input-v3"
    assert decision.state["inputs"]["anomaly_score"] == pytest.approx(0.85)
    assert {
        key: value for key, value in decision.state["inputs"].items() if key != "anomaly_score"
    } == {
        "confidence": 1.0,
        "known_threat": False,
        "asset_criticality": "medium",
        "recent_alert_count": 0,
        "memory": None,  # this processor runs without immune memory
        "detection_level": None,  # the v1 rule policy reads score bands
    }
    assert decision.state["sources"] == {
        "anomaly_score": "fusion.final_anomaly_score",
        "detection_level": None,
        "confidence": "fusion_evidence_coverage",
        "known_threat": "threat.known_threat",
        "asset_criticality": "configured_default",
        "recent_alert_count": "policy_decisions",
    }
    assert decision.state["known_threat"] == {"analyst": False, "immune_memory": None}
    assert decision.state["memory"]["status"] == "disabled"


async def test_the_detection_level_sets_severity_and_action_under_v2(
    migrated_database: Database,
) -> None:
    """pentra.pdf §3 step 4: 0.85 is ``high`` (critical starts at 0.9): severity high, block."""
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.85)
    accepted = await final(migrated_database, anomaly.anomaly_id)
    assert accepted.result.detection_level == "high"
    levelled = ResponsePolicy(
        algorithm="baseline-rules-v2",
        levels=LevelThresholds(low=0.3, medium=0.5, high=0.7, critical=0.9),
    )

    outcome = await processor(migrated_database, rule_policy=levelled).process(accepted)

    assert outcome.relation == "opened"
    assert outcome.rule_decision == "block"
    opened = await threat(migrated_database, threat_of(outcome))
    assert opened.severity == "high"  # the v1 bands call 0.85 critical
    [decision] = await decisions(migrated_database, anomaly.anomaly_id)
    assert decision.reason_codes == ["SCORE_IN_BLOCK_BAND"]
    assert decision.state["inputs"]["detection_level"] == "high"
    assert decision.state["sources"]["detection_level"] == "fusion.detection_level"
    assert decision.state["fusion"]["detection_level"] == "high"
    assert decision.state["fusion"]["threshold_context"] == "base"


async def test_a_low_level_opens_no_threat_under_v2(migrated_database: Database) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.4)
    levelled = ResponsePolicy(
        algorithm="baseline-rules-v2",
        levels=LevelThresholds(low=0.3, medium=0.5, high=0.7, critical=0.9),
    )
    outcome = await processor(migrated_database, rule_policy=levelled).process(
        await final(migrated_database, anomaly.anomaly_id)
    )
    assert outcome.threat_id is None
    assert outcome.rule_decision == "monitor"


async def test_lineage_runs_from_threat_to_security_event_and_back(
    migrated_database: Database,
) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    outcome = await processor(migrated_database).process(
        await final(migrated_database, anomaly.anomaly_id)
    )

    async with migrated_database.session() as session:
        forward = (
            await session.execute(
                select(
                    ThreatAnomalyRecord.anomaly_result_id,
                    FeatureVectorRecord.id,
                    SecurityEventRecord.event_id,
                    PolicyDecisionRecord.decision,
                )
                .select_from(ThreatAnomalyRecord)
                .join(
                    AnomalyResultRecord,
                    AnomalyResultRecord.id == ThreatAnomalyRecord.anomaly_result_id,
                )
                .join(
                    FeatureVectorRecord,
                    FeatureVectorRecord.id == AnomalyResultRecord.feature_vector_id,
                )
                .join(
                    SecurityEventRecord,
                    SecurityEventRecord.event_id == FeatureVectorRecord.event_id,
                )
                .join(
                    ThreatEventRecord,
                    (ThreatEventRecord.event_id == SecurityEventRecord.event_id)
                    & (ThreatEventRecord.threat_id == ThreatAnomalyRecord.threat_id),
                )
                .join(
                    PolicyDecisionRecord,
                    PolicyDecisionRecord.anomaly_result_id == ThreatAnomalyRecord.anomaly_result_id,
                )
                .where(ThreatAnomalyRecord.threat_id == outcome.threat_id)
            )
        ).one()
        backward = (
            await session.execute(
                select(ThreatAnomalyRecord.threat_id).where(
                    ThreatAnomalyRecord.anomaly_result_id == anomaly.anomaly_id
                )
            )
        ).scalar_one()

    assert forward == (anomaly.anomaly_id, anomaly.vector.id, anomaly.event_id, "block")
    assert backward == outcome.threat_id


# ------------------------------------------------------------------------------ idempotency


@pytest.mark.parametrize("deliveries", [1, 2, 10])
async def test_redelivery_never_duplicates(migrated_database: Database, deliveries: int) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    accepted = await final(migrated_database, anomaly.anomaly_id)
    worker = processor(migrated_database)

    outcomes = [await worker.process(accepted) for _ in range(deliveries)]

    assert [outcome.duplicate for outcome in outcomes] == [False] + [True] * (deliveries - 1)
    assert {outcome.threat_id for outcome in outcomes} == {outcomes[0].threat_id}
    assert [outcome.relation for outcome in outcomes[1:]] == ["existing"] * (deliveries - 1)
    assert await count(migrated_database, ThreatRecord) == 1
    assert await count(migrated_database, ThreatAnomalyRecord) == 1
    assert await count(migrated_database, PolicyDecisionRecord) == 1
    assert (await threat(migrated_database, threat_of(outcomes[0]))).event_count == 1


async def test_concurrent_workers_on_one_anomaly_create_one_threat(
    migrated_database: Database,
) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    accepted = await final(migrated_database, anomaly.anomaly_id)

    outcomes = await asyncio.gather(
        *(processor(migrated_database).process(accepted) for _ in range(6))
    )

    assert len({outcome.threat_id for outcome in outcomes}) == 1
    assert sum(not outcome.duplicate for outcome in outcomes) == 1
    assert await count(migrated_database, ThreatRecord) == 1
    assert await count(migrated_database, PolicyDecisionRecord) == 1


async def test_concurrent_anomalies_of_one_host_share_one_threat(
    migrated_database: Database,
) -> None:
    anomalies = [
        await stored(migrated_database, host="h1", at=NOW + timedelta(seconds=i), score=0.8, seed=i)
        for i in range(5)
    ]
    accepted = [await final(migrated_database, item.anomaly_id) for item in anomalies]

    outcomes = await asyncio.gather(*(processor(migrated_database).process(a) for a in accepted))

    assert len({outcome.threat_id for outcome in outcomes}) == 1
    assert sorted(outcome.relation or "" for outcome in outcomes) == ["joined"] * 4 + ["opened"]
    opened = await threat(migrated_database, threat_of(outcomes[0]))
    assert opened.event_count == 5
    assert len(await links(migrated_database, opened.id)) == 5


# ------------------------------------------------------------------------ joining threats


async def test_related_anomalies_join_and_unrelated_ones_open(migrated_database: Database) -> None:
    worker = processor(migrated_database, immune_threat_join_window_seconds=600)
    first = await stored(migrated_database, host="h1", at=NOW, score=0.6, seed=1)
    later = await stored(
        migrated_database, host="h1", at=NOW + timedelta(minutes=5), score=0.95, seed=2
    )
    elsewhere = await stored(migrated_database, host="h2", at=NOW, score=0.8, seed=3)
    much_later = await stored(
        migrated_database, host="h1", at=NOW + timedelta(hours=2), score=0.8, seed=4
    )

    opened = await worker.process(await final(migrated_database, first.anomaly_id))
    joined = await worker.process(await final(migrated_database, later.anomaly_id))
    other_host = await worker.process(await final(migrated_database, elsewhere.anomaly_id))
    after_window = await worker.process(await final(migrated_database, much_later.anomaly_id))

    assert (opened.relation, joined.relation) == ("opened", "joined")
    assert joined.threat_id == opened.threat_id
    assert other_host.relation == after_window.relation == "opened"
    assert len({opened.threat_id, other_host.threat_id, after_window.threat_id}) == 3
    grown = await threat(migrated_database, threat_of(opened))
    assert grown.event_count == 2
    assert grown.anomaly_score == pytest.approx(0.95)  # raised by the stronger anomaly
    assert grown.severity == "critical"
    assert grown.last_seen == NOW + timedelta(minutes=5)


async def test_only_open_or_investigating_threats_are_joined(migrated_database: Database) -> None:
    worker = processor(migrated_database)
    first = await stored(migrated_database, host="h1", at=NOW, score=0.8, seed=1)
    opened = await worker.process(await final(migrated_database, first.anomaly_id))
    async with migrated_database.transaction() as session:
        await ThreatRepository(session).update_status(threat_of(opened), ThreatStatus.RESOLVED)
    second = await stored(
        migrated_database, host="h1", at=NOW + timedelta(minutes=1), score=0.8, seed=2
    )

    after = await worker.process(await final(migrated_database, second.anomaly_id))

    assert after.relation == "opened"
    assert after.threat_id != opened.threat_id


async def test_anomalies_below_the_threat_threshold_do_not_join(
    migrated_database: Database,
) -> None:
    worker = processor(migrated_database)
    first = await stored(migrated_database, host="h1", at=NOW, score=0.8, seed=1)
    opened = await worker.process(await final(migrated_database, first.anomaly_id))
    weak = await stored(
        migrated_database, host="h1", at=NOW + timedelta(minutes=1), score=0.4, seed=2
    )

    outcome = await worker.process(await final(migrated_database, weak.anomaly_id))

    assert outcome.threat_id is None
    assert (await threat(migrated_database, threat_of(opened))).event_count == 1


# ------------------------------------------------------------------------- policy inputs


async def test_known_threats_and_repeated_alerts_reach_the_rule_policy(
    migrated_database: Database,
) -> None:
    worker = processor(migrated_database)
    outcomes = []
    for index in range(3):
        anomaly = await stored(
            migrated_database, host="h1", at=NOW + timedelta(minutes=index), score=0.55, seed=index
        )
        outcomes.append(await worker.process(await final(migrated_database, anomaly.anomaly_id)))
    async with migrated_database.transaction() as session:
        await ThreatRepository(session).update(
            threat_of(outcomes[0]),
            ThreatUpdate(known_threat=True),
        )
    fourth = await stored(
        migrated_database, host="h1", at=NOW + timedelta(minutes=3), score=0.55, seed=9
    )

    last = await worker.process(await final(migrated_database, fourth.anomaly_id))

    [decision] = await decisions(migrated_database, fourth.anomaly_id)
    assert decision.state["inputs"]["recent_alert_count"] == 3
    assert decision.state["inputs"]["known_threat"] is True
    assert decision.state["sources"]["known_threat"] == "threat.known_threat"
    assert "ESCALATED_KNOWN_THREAT" in decision.reason_codes
    assert last.rule_decision == "rate_limit"
    assert [outcome.rule_decision for outcome in outcomes] == ["alert"] * 3


async def test_recent_alerts_count_only_the_preceding_window(migrated_database: Database) -> None:
    worker = processor(migrated_database, immune_recent_alert_window_seconds=60)
    early = await stored(migrated_database, host="h1", at=NOW, score=0.55, seed=1)
    late = await stored(
        migrated_database, host="h1", at=NOW + timedelta(minutes=5), score=0.55, seed=2
    )
    await worker.process(await final(migrated_database, early.anomaly_id))

    await worker.process(await final(migrated_database, late.anomaly_id))

    [decision] = await decisions(migrated_database, late.anomaly_id)
    assert decision.state["inputs"]["recent_alert_count"] == 0


async def test_asset_criticality_comes_from_configuration(migrated_database: Database) -> None:
    worker = processor(migrated_database, immune_asset_criticality={"db-01": "critical"})
    listed = await stored(migrated_database, host="db-01", at=NOW, score=0.35, seed=1)
    unlisted = await stored(migrated_database, host="web-01", at=NOW, score=0.35, seed=2)

    critical = await worker.process(await final(migrated_database, listed.anomaly_id))
    default = await worker.process(await final(migrated_database, unlisted.anomaly_id))

    [listed_decision] = await decisions(migrated_database, listed.anomaly_id)
    [default_decision] = await decisions(migrated_database, unlisted.anomaly_id)
    assert listed_decision.state["sources"]["asset_criticality"] == "configured_host"
    assert default_decision.state["sources"]["asset_criticality"] == "configured_default"
    assert (critical.rule_decision, default.rule_decision) == ("alert", "monitor")


async def test_degraded_results_carry_lower_confidence(migrated_database: Database) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.85, warmup=True)

    outcome = await processor(migrated_database).process(
        await final(migrated_database, anomaly.anomaly_id)
    )

    [decision] = await decisions(migrated_database, anomaly.anomaly_id)
    confidence = decision.state["inputs"]["confidence"]
    assert 0 < confidence < 1
    assert decision.state["fusion"]["degraded"] is True
    assert decision.state["fusion"]["missing_detectors"] == ["statistical"]
    assert (await threat(migrated_database, threat_of(outcome))).confidence == pytest.approx(
        confidence
    )


# ----------------------------------------------------------------------------- quarantine


async def test_an_unstored_anomaly_is_refused(migrated_database: Database) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    accepted = await final(migrated_database, anomaly.anomaly_id)
    async with migrated_database.transaction() as session:
        await session.execute(
            text("DELETE FROM adis.anomaly_results WHERE id = :id"), {"id": anomaly.anomaly_id}
        )

    with pytest.raises(AnomalyNotStoredError):
        await processor(migrated_database).process(accepted)
    assert await count(migrated_database, PolicyDecisionRecord) == 0


async def test_an_anomaly_disagreeing_with_its_stored_result_is_refused(
    migrated_database: Database,
) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    signals = {
        name: contribution(name, result, anomaly.vector, expected_version=version(result))
        for name, result in results(anomaly.vector, (0.1, 0.1, 0.1)).items()
    }
    forged = fuse(anomaly.vector, signals, fusion_policy())  # same identity, other score
    assert forged.id == anomaly.anomaly_id

    with pytest.raises(AnomalyMismatchError):
        await processor(migrated_database).process(FinalAnomaly(result=forged, trace_id="f" * 32))
    assert await count(migrated_database, ThreatRecord) == 0


# ------------------------------------------------------------------------ shadow DQN


async def dqn(migrated_database: Database, action: Decision) -> LoadedDQN:
    return LoadedDQN(
        policy=always(action),
        registry_version_id=await registered_dqn(migrated_database, version=f"v-{action}"),
    )


async def test_a_shadow_dqn_decision_is_stored_beside_the_authoritative_rule(
    migrated_database: Database,
) -> None:
    shadow = await dqn(migrated_database, "deploy_honeypot")
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.35)

    outcome = await processor(migrated_database, dqn=shadow).process(
        await final(migrated_database, anomaly.anomaly_id)
    )

    rule, learned = await decisions(migrated_database, anomaly.anomaly_id)
    assert (rule.policy_type, rule.role, rule.decision) == ("rule", "authoritative", "monitor")
    assert (learned.policy_type, learned.role) == ("dqn", "shadow")
    assert learned.decision == outcome.dqn_decision == "deploy_honeypot"
    assert learned.model_version_id == shadow.registry_version_id
    assert learned.policy_version == shadow.policy.policy_version
    assert learned.execution == "recommendation_only"
    assert learned.disruptive is True
    assert learned.state_version == "adis-rl-observation-v1"
    assert len(learned.state["observation"]) == 16
    assert learned.state["inputs"]["response_success_rate"] == 0.5
    assert learned.state["sources"]["response_success_rate"] == "no_executed_responses"
    assert set(learned.constraint_violations) == {
        "HONEYPOT_NOT_ENABLED",
        "HONEYPOT_ASSET_TOO_CRITICAL",
        "MORE_DISRUPTIVE_THAN_RULE_POLICY",
    }
    assert outcome.gate_violations == tuple(learned.constraint_violations)


async def test_the_shadow_dqn_sees_its_own_previous_decisions(migrated_database: Database) -> None:
    shadow = await dqn(migrated_database, "monitor")  # the rule policy says alert here
    worker = processor(migrated_database, dqn=shadow)
    first = await stored(migrated_database, host="h1", at=NOW, score=0.6, seed=1)
    second = await stored(
        migrated_database, host="h1", at=NOW + timedelta(minutes=1), score=0.6, seed=2
    )
    await worker.process(await final(migrated_database, first.anomaly_id))

    await worker.process(await final(migrated_database, second.anomaly_id))

    _, learned = await decisions(migrated_database, second.anomaly_id)
    assert learned.state["inputs"]["recent_responses"] == ["monitor"]  # its own, not the rule's
    observation = learned.state["observation"]
    assert observation[9 + 1] == 1.0  # previous response one-hot: monitor
    assert observation[8] == pytest.approx(0.05 / 2.0)  # pressure: monitor impact / capacity
    rule, _ = await decisions(migrated_database, first.anomaly_id)
    assert rule.decision == "alert"


async def test_redelivery_with_a_shadow_dqn_adds_nothing(migrated_database: Database) -> None:
    shadow = await dqn(migrated_database, "block")
    worker = processor(migrated_database, dqn=shadow)
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    accepted = await final(migrated_database, anomaly.anomaly_id)

    first = await worker.process(accepted)
    again = await worker.process(accepted)

    assert first.dqn_created is True
    assert again.duplicate
    assert again.dqn_decision == "block"
    assert await count(migrated_database, PolicyDecisionRecord) == 2


# -------------------------------------------------------------------- database guarantees


async def test_decisions_are_append_only_and_recommendation_only(
    migrated_database: Database,
) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    await processor(migrated_database).process(await final(migrated_database, anomaly.anomaly_id))
    [decision] = await decisions(migrated_database, anomaly.anomaly_id)

    for change in ({"decision": "no_action"}, {"execution": "executed"}):
        with pytest.raises(DBAPIError):
            async with migrated_database.transaction() as session:
                await session.execute(
                    update(PolicyDecisionRecord)
                    .where(PolicyDecisionRecord.id == decision.id)
                    .values(**change)
                )
    with pytest.raises(DBAPIError):
        async with migrated_database.transaction() as session:
            await session.execute(
                update(ThreatAnomalyRecord)
                .where(ThreatAnomalyRecord.anomaly_result_id == anomaly.anomaly_id)
                .values(relation="joined")
            )


@pytest.mark.parametrize(
    "changes",
    [
        {"execution": "executed"},
        {"decision": "reboot"},
        {"decision": "block", "disruptive": False},
        {"policy_type": "dqn", "role": "shadow"},  # a DQN row needs its model version
        {"policy_type": "rule", "role": "shadow"},
        {"state": []},
    ],
)
async def test_the_database_refuses_invalid_decisions(
    migrated_database: Database, changes: dict[str, Any]
) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.3)
    row: dict[str, Any] = {
        "id": anomaly.anomaly_id,
        "anomaly_result_id": anomaly.anomaly_id,
        "host_id": "h1",
        "observed_at": NOW,
        "policy_type": "rule",
        "role": "authoritative",
        "policy_version": "v1:x",
        "decision": "monitor",
        "disruptive": False,
        "execution": "recommendation_only",
        "reason_codes": [],
        "constraint_violations": [],
        "state_version": "rule-input-v1",
        "state": {},
        "trace_id": "a" * 32,
        **changes,
    }

    with pytest.raises(IntegrityError):
        async with migrated_database.transaction() as session:
            session.add(PolicyDecisionRecord(**row))


async def test_an_anomaly_with_decisions_cannot_be_deleted(migrated_database: Database) -> None:
    anomaly = await stored(migrated_database, host="h1", at=NOW, score=0.9)
    await processor(migrated_database).process(await final(migrated_database, anomaly.anomaly_id))

    with pytest.raises(IntegrityError):
        async with migrated_database.transaction() as session:
            await session.execute(
                text("DELETE FROM adis.anomaly_results WHERE id = :id"), {"id": anomaly.anomaly_id}
            )
