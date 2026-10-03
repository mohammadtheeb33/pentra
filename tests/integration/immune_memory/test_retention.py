"""The documented whole-schema retention order, with immune memory (ADIS-P45-005).

Learned incidents are long-term memory provenance: a threat with a memory encounter is
kept with everything its evidence leads to (its decisions, responses and their records,
anomaly results, feature vectors and security events). A retention pass prunes the
rest, in this order, without one foreign-key violation. The statements are the ones in
docs/DATA_MODEL.md (there with the cut-off conditions; here every row is "old"), run
in a transaction that is rolled back.
"""

from pathlib import Path
from typing import Final
from uuid import UUID

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from packages.database import Database
from packages.database.repositories import ImmuneMemoryRepository, memory_row_id
from packages.immune_memory import Fingerprint
from packages.threats import ThreatStatus
from tests.integration.immune_memory.test_learning import (
    HOSTS,
    Contained,
    contain,
    fingerprint_of,
    learner,
)
from tests.integration.response_engine.support import FaultyLab, set_threat_status

pytestmark = pytest.mark.integration

RETENTION_ORDER: Final = (
    # 1. The records of responses that are not memory provenance.
    (
        "DELETE FROM adis.operator_notifications WHERE response_id IN (SELECT id FROM "
        "adis.response_actions WHERE threat_id IS NULL OR threat_id NOT IN (SELECT "
        "threat_id FROM adis.immune_memory_encounters))"
    ),
    (
        "DELETE FROM adis.alerts WHERE response_id IN (SELECT id FROM adis.response_actions "
        "WHERE threat_id IS NULL OR threat_id NOT IN (SELECT threat_id FROM "
        "adis.immune_memory_encounters))"
    ),
    (
        "DELETE FROM adis.defensive_events WHERE response_id IN (SELECT id FROM "
        "adis.response_actions WHERE threat_id IS NULL OR threat_id NOT IN (SELECT "
        "threat_id FROM adis.immune_memory_encounters))"
    ),
    (
        "DELETE FROM adis.monitoring_requests WHERE response_id IN (SELECT id FROM "
        "adis.response_actions WHERE threat_id IS NULL OR threat_id NOT IN (SELECT "
        "threat_id FROM adis.immune_memory_encounters))"
    ),
    (
        "DELETE FROM adis.response_approvals WHERE response_id IN (SELECT id FROM "
        "adis.response_actions WHERE threat_id IS NULL OR threat_id NOT IN (SELECT "
        "threat_id FROM adis.immune_memory_encounters))"
    ),
    # 2. The responses.
    (
        "DELETE FROM adis.response_actions WHERE threat_id IS NULL OR threat_id NOT IN "
        "(SELECT threat_id FROM adis.immune_memory_encounters)"
    ),
    # 3, 4. Eligibility verdicts and decisions of threats that are not memory provenance.
    (
        "DELETE FROM adis.execution_eligibility WHERE decision_id IN (SELECT id FROM "
        "adis.policy_decisions WHERE threat_id IS NULL OR threat_id NOT IN (SELECT "
        "threat_id FROM adis.immune_memory_encounters))"
    ),
    (
        "DELETE FROM adis.policy_decisions WHERE threat_id IS NULL OR threat_id NOT IN "
        "(SELECT threat_id FROM adis.immune_memory_encounters)"
    ),
    # 5. Clustering runs (cascades clusters, members and noise).
    ("DELETE FROM adis.cluster_runs"),
    # 6. Threats (cascades their event and anomaly links, fingerprints and bookkeeping).
    (
        "DELETE FROM adis.threats WHERE id NOT IN (SELECT threat_id FROM "
        "adis.immune_memory_encounters)"
    ),
    # 7. Published anomaly results nothing kept refers to (pending ones are the outbox).
    (
        "DELETE FROM adis.anomaly_results WHERE published_at IS NOT NULL AND id NOT IN "
        "(SELECT anomaly_result_id FROM adis.threat_anomalies UNION SELECT "
        "anomaly_result_id FROM adis.policy_decisions UNION SELECT anomaly_result_id FROM "
        "adis.response_actions UNION SELECT anomaly_result_id FROM "
        "adis.execution_eligibility UNION SELECT source_anomaly_result_id FROM "
        "adis.threat_fingerprints)"
    ),
    # 8. Feature vectors no remaining result refers to.
    (
        "DELETE FROM adis.feature_vectors WHERE id NOT IN (SELECT feature_vector_id FROM "
        "adis.anomaly_results)"
    ),
    # 10. Security events, last (9, event labels: only with their labelled data set).
    (
        "DELETE FROM adis.security_events WHERE event_id NOT IN (SELECT first_event_id FROM "
        "adis.threats UNION SELECT event_id FROM adis.threat_events UNION SELECT event_id "
        "FROM adis.anomaly_results UNION SELECT event_id FROM adis.event_labels)"
    ),
)


async def test_retention_keeps_learned_incidents_and_prunes_the_rest(
    migrated_database: Database, tmp_path: Path
) -> None:
    lab = FaultyLab(HOSTS)
    learned = await contain(migrated_database, tmp_path, lab, host=HOSTS[0])
    await set_threat_status(migrated_database, learned.threat_id, ThreatStatus.RESOLVED)
    await learner(migrated_database).run_once()
    unlearned = await contain(migrated_database, tmp_path, lab, host=HOSTS[1])
    fingerprint = await fingerprint_of(migrated_database, learned.threat_id)

    async with migrated_database.session() as session:
        transaction = await session.begin()
        try:
            await prune_and_check(session, learned.threat_id, unlearned, fingerprint)
        finally:
            await transaction.rollback()


async def prune_and_check(
    session: AsyncSession, kept: UUID, unlearned: Contained, fingerprint: Fingerprint
) -> None:
    """Run the retention order; the learned incident must survive whole."""
    # Everything is older than the cut-off, and the outbox has been published.
    await session.execute(text("UPDATE adis.anomaly_results SET published_at = now()"))
    for statement in RETENTION_ORDER:
        await session.execute(text(statement))  # no foreign-key violation

    async def rows(sql: str, **values: object) -> int:
        return int((await session.execute(text(sql), values)).scalar_one())

    assert await rows("SELECT count(*) FROM adis.threats WHERE id = :t", t=unlearned.threat_id) == 0
    assert (
        await rows(
            "SELECT count(*) FROM adis.response_actions WHERE id = :r",
            r=unlearned.response_id,
        )
        == 0
    )
    # The learned incident is kept whole, back to its security event.
    chain = await rows(
        "SELECT count(*) FROM adis.immune_memory_encounters e "
        "JOIN adis.threats t ON t.id = e.threat_id "
        "JOIN adis.response_actions r ON r.id = e.response_id "
        "JOIN adis.policy_decisions d ON d.id = r.decision_id "
        "JOIN adis.execution_eligibility v ON v.decision_id = d.id "
        "JOIN adis.anomaly_results a ON a.id = d.anomaly_result_id "
        "JOIN adis.feature_vectors f ON f.id = a.feature_vector_id "
        "JOIN adis.security_events s ON s.event_id = f.event_id "
        "JOIN adis.threat_fingerprints p ON p.threat_id = t.id "
        "WHERE e.threat_id = :t",
        t=kept,
    )
    assert chain == 1
    repo = ImmuneMemoryRepository(session)
    memory = await repo.memory(fingerprint)
    recomputed = await repo.recompute(memory_row_id(fingerprint))
    assert memory is not None
    assert recomputed.aggregate == memory.aggregate  # the evidence is intact
