"""Phase 5 records: immune memory (docs/IMMUNE_MEMORY.md).

- ``threat_fingerprints``: the behavior fingerprint of each threat, taken from its opening
  anomaly; one row per threat and fingerprint scheme (type and version), append-only.
- ``immune_memory``: one aggregate per fingerprint. Its counters are kept consistent by
  CHECK constraints, and a trigger keeps its identity, its seen interval monotonic and
  its revision increasing by exactly one per change.
- ``immune_memory_encounters``: the evidence, append-only. One row per conclusion about
  one threat; a threat's current encounter is its highest ``sequence``, and every
  encounter records the memory revision it produced.
- ``immune_memory_learning``: the learner's bookkeeping per threat and scheme (current
  encounter and the watermarks it saw); mutable and rebuildable, never evidence.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    ForeignKey,
    Index,
    Integer,
    SmallInteger,
    String,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base

FINGERPRINT_TYPE_CHECK = "fingerprint_type IN ('behavior')"
FINGERPRINT_FORMAT_CHECK = "fingerprint ~ '^[0-9a-f]{64}$'"
CONTAINMENT_SQL = "('rate_limit', 'deploy_honeypot', 'block', 'isolate')"
SAMPLE_OUTCOMES_SQL = (
    "('verified_success', 'execution_failed', 'compensated', 'rolled_back', 'rollback_failed')"
)
OUTCOMES_SQL = (
    "('verified_success', 'execution_failed', 'compensated', 'rolled_back', "
    "'rollback_failed', 'simulated', 'not_executed')"
)
SEVERITIES_SQL = "('info', 'low', 'medium', 'high', 'critical')"
THREAT_STATUSES_SQL = "('open', 'investigating', 'contained', 'resolved', 'false_positive')"
ACTION_COLUMNS = ("rate_limit", "deploy_honeypot", "block", "isolate")


class ThreatFingerprintRecord(Base):
    """A threat's fingerprint under one scheme, and the evidence it was computed from.

    ``normalized_input`` is the canonical input that was hashed: controlled vocabularies,
    port classes and activity levels only, never raw telemetry. ``(fingerprint_type,
    fingerprint_version, fingerprint)`` finds every threat that showed the same behavior.
    """

    __tablename__ = "threat_fingerprints"
    __table_args__ = (
        CheckConstraint(FINGERPRINT_TYPE_CHECK, name="fingerprint_type"),
        CheckConstraint("fingerprint_version >= 1", name="fingerprint_version"),
        CheckConstraint(FINGERPRINT_FORMAT_CHECK, name="fingerprint_format"),
        CheckConstraint("jsonb_typeof(normalized_input) = 'object'", name="input_object"),
        Index(
            "uq_threat_fingerprints_threat_scheme",
            "threat_id",
            "fingerprint_type",
            "fingerprint_version",
            unique=True,
        ),
        Index(
            "ix_threat_fingerprints_fingerprint",
            "fingerprint_type",
            "fingerprint_version",
            "fingerprint",
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    threat_id: Mapped[UUID] = mapped_column(ForeignKey("adis.threats.id", ondelete="CASCADE"))
    fingerprint_type: Mapped[str] = mapped_column(String(32))
    fingerprint_version: Mapped[int] = mapped_column(SmallInteger)
    fingerprint: Mapped[str] = mapped_column(String(64))
    source_anomaly_result_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.anomaly_results.id", ondelete="RESTRICT")
    )
    normalized_input: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


def _action_checks() -> tuple[CheckConstraint, ...]:
    checks: list[CheckConstraint] = []
    for action in ACTION_COLUMNS:
        checks.append(
            CheckConstraint(
                f"{action}_successes >= 0 AND {action}_successes <= {action}_samples",
                name=f"{action}_counts",
            )
        )
    return tuple(checks)


class ImmuneMemoryRecord(Base):
    """What one behavior's verified encounters add up to; Supabase is its source of truth."""

    __tablename__ = "immune_memory"
    __table_args__ = (
        CheckConstraint(FINGERPRINT_TYPE_CHECK, name="fingerprint_type"),
        CheckConstraint("fingerprint_version >= 1", name="fingerprint_version"),
        CheckConstraint(FINGERPRINT_FORMAT_CHECK, name="fingerprint_format"),
        CheckConstraint("first_seen <= last_seen", name="seen_order"),
        CheckConstraint("verified_threat_count >= 0 AND false_positive_count >= 0", name="counts"),
        CheckConstraint(
            "encounter_count = verified_threat_count + false_positive_count",
            name="encounter_count",
        ),
        *_action_checks(),
        CheckConstraint(
            "response_sample_count = rate_limit_samples + deploy_honeypot_samples "
            "+ block_samples + isolate_samples",
            name="response_sample_count",
        ),
        CheckConstraint(
            "response_sample_count <= verified_threat_count", name="samples_of_verified"
        ),
        CheckConstraint(
            "severity_rank_sum >= 0 AND severity_rank_sum <= 4 * verified_threat_count",
            name="severity_rank_sum",
        ),
        CheckConstraint(
            f"best_action IS NULL OR best_action IN {CONTAINMENT_SQL}", name="best_action"
        ),
        CheckConstraint("best_action_rule IN ('best-action-v1')", name="best_action_rule"),
        CheckConstraint("revision >= 1", name="revision"),
        CheckConstraint("jsonb_typeof(metadata) = 'object'", name="metadata_object"),
        Index(
            "uq_immune_memory_fingerprint",
            "fingerprint_type",
            "fingerprint_version",
            "fingerprint",
            unique=True,
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    fingerprint_type: Mapped[str] = mapped_column(String(32))
    fingerprint_version: Mapped[int] = mapped_column(SmallInteger)
    fingerprint: Mapped[str] = mapped_column(String(64))
    first_seen: Mapped[datetime]
    last_seen: Mapped[datetime]
    encounter_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    verified_threat_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    false_positive_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    rate_limit_samples: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    rate_limit_successes: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    deploy_honeypot_samples: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    deploy_honeypot_successes: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    block_samples: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    block_successes: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    isolate_samples: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    isolate_successes: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    response_sample_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    severity_rank_sum: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    best_action: Mapped[str | None] = mapped_column(String(32))
    best_action_rule: Mapped[str] = mapped_column(String(32), server_default="best-action-v1")
    revision: Mapped[int] = mapped_column(Integer)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, server_default=text("'{}'::jsonb")
    )
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ImmuneMemoryEncounterRecord(Base):
    """What memory concluded about one threat, once; never changed (evidence)."""

    __tablename__ = "immune_memory_encounters"
    __table_args__ = (
        CheckConstraint("sequence >= 1", name="sequence"),
        CheckConstraint("memory_revision >= 1", name="memory_revision"),
        CheckConstraint(
            "classification IN ('verified_threat', 'false_positive', 'retracted')",
            name="classification",
        ),
        CheckConstraint(f"threat_status IN {THREAT_STATUSES_SQL}", name="threat_status"),
        CheckConstraint(
            "(classification = 'verified_threat') = (threat_status = 'resolved') "
            "AND (classification = 'false_positive') = (threat_status = 'false_positive')",
            name="classification_of_status",
        ),
        CheckConstraint(f"severity IN {SEVERITIES_SQL}", name="severity"),
        CheckConstraint("threat_first_seen <= threat_last_seen", name="threat_seen_order"),
        CheckConstraint(f"action IS NULL OR action IN {CONTAINMENT_SQL}", name="action"),
        CheckConstraint(
            f"action_outcome IS NULL OR action_outcome IN {OUTCOMES_SQL}", name="action_outcome"
        ),
        CheckConstraint(
            "(response_id IS NULL) = (action IS NULL) "
            "AND (action IS NULL) = (action_outcome IS NULL)",
            name="response_evidence",
        ),
        CheckConstraint(
            "classification <> 'retracted' OR response_id IS NULL", name="retracted_bare"
        ),
        CheckConstraint(
            "action_success IS NOT DISTINCT FROM (CASE WHEN classification = 'verified_threat' "
            f"AND action_outcome IN {SAMPLE_OUTCOMES_SQL} "
            "THEN action_outcome = 'verified_success' END)",
            name="action_success_rule",
        ),
        CheckConstraint("outcome_rule IN ('action-outcome-v1')", name="outcome_rule"),
        CheckConstraint("evidence_sha256 ~ '^[0-9a-f]{64}$'", name="evidence_sha256_format"),
        CheckConstraint("jsonb_typeof(evidence) = 'object'", name="evidence_object"),
        Index(
            "uq_immune_memory_encounters_threat_sequence",
            "memory_id",
            "threat_id",
            "sequence",
            unique=True,
        ),
        Index("uq_immune_memory_encounters_revision", "memory_id", "memory_revision", unique=True),
        Index("ix_immune_memory_encounters_threat_id", "threat_id"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    memory_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.immune_memory.id", ondelete="RESTRICT")
    )
    threat_id: Mapped[UUID] = mapped_column(ForeignKey("adis.threats.id", ondelete="RESTRICT"))
    sequence: Mapped[int] = mapped_column(Integer)
    memory_revision: Mapped[int] = mapped_column(Integer)
    classification: Mapped[str] = mapped_column(String(16))
    threat_status: Mapped[str] = mapped_column(String(16))
    threat_type: Mapped[str] = mapped_column(String(64))
    severity: Mapped[str] = mapped_column(String(16))
    threat_first_seen: Mapped[datetime]
    threat_last_seen: Mapped[datetime]
    classified_at: Mapped[datetime]
    response_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("adis.response_actions.id", ondelete="RESTRICT")
    )
    action: Mapped[str | None] = mapped_column(String(32))
    action_outcome: Mapped[str | None] = mapped_column(String(32))
    action_success: Mapped[bool | None] = mapped_column(Boolean)
    outcome_rule: Mapped[str] = mapped_column(String(32))
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB)
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ImmuneMemoryLearningRecord(Base):
    """The learner's bookkeeping for one threat and scheme (mutable, rebuildable).

    The memory and current encounter it concluded, their classification and evidence
    hash, and the watermarks it saw (the threat's ``updated_at``, the latest
    ``updated_at`` of its responses): a threat whose watermarks moved is re-evaluated.
    Not evidence: the encounters are.
    """

    __tablename__ = "immune_memory_learning"
    __table_args__ = (
        CheckConstraint(
            "classification IN ('verified_threat', 'false_positive', 'retracted')",
            name="classification",
        ),
        CheckConstraint("evidence_sha256 ~ '^[0-9a-f]{64}$'", name="evidence_sha256_format"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    threat_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.threats.id", ondelete="CASCADE"), primary_key=True
    )
    fingerprint_type: Mapped[str] = mapped_column(String(32), primary_key=True)
    fingerprint_version: Mapped[int] = mapped_column(SmallInteger, primary_key=True)
    memory_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.immune_memory.id", ondelete="RESTRICT")
    )
    encounter_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.immune_memory_encounters.id", ondelete="RESTRICT")
    )
    classification: Mapped[str] = mapped_column(String(16))
    evidence_sha256: Mapped[str] = mapped_column(String(64))
    threat_updated_at: Mapped[datetime]
    responses_updated_at: Mapped[datetime | None]
    evaluated_at: Mapped[datetime] = mapped_column(server_default=func.now())
