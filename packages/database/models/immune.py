"""Phase 3 runtime records: anomaly-to-threat links, policy decisions and clustering noise.

All four tables are append-only (a trigger refuses updates):

- ``threat_anomalies`` links each final anomaly result to at most one threat (the
  primary key is the anomaly), which makes redelivery idempotent and records lineage;
- ``policy_decisions`` stores every recommendation with the state it was computed from.
  One row per anomaly, policy type and policy version; recommendation-only by CHECK;
- ``cluster_noise`` records which anomalies a clustering run left unclustered;
- ``execution_eligibility`` records, for each authoritative decision, whether a response
  executor may act on it and every reason it may not (the pre-Phase-4 interlock).
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import Boolean, CheckConstraint, ForeignKey, Index, String, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base

DECISION_CHECK = (
    "decision IN ('no_action', 'monitor', 'alert', 'rate_limit', 'deploy_honeypot', "
    "'block', 'isolate')"
)
DISRUPTIVE_CHECK = "disruptive = (decision IN ('block', 'isolate', 'deploy_honeypot'))"
ACTIVE_RESPONSE_SQL = "('rate_limit', 'deploy_honeypot', 'block', 'isolate')"


class ThreatAnomalyRecord(Base):
    """The threat a final anomaly result opened or joined (at most one per anomaly)."""

    __tablename__ = "threat_anomalies"
    __table_args__ = (
        CheckConstraint("relation IN ('opened', 'joined')", name="relation"),
        Index("ix_threat_anomalies_threat_id", "threat_id"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    anomaly_result_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.anomaly_results.id", ondelete="RESTRICT"), primary_key=True
    )
    threat_id: Mapped[UUID] = mapped_column(ForeignKey("adis.threats.id", ondelete="CASCADE"))
    relation: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class PolicyDecisionRecord(Base):
    """One recommendation: which policy and version decided what, from which state, and why."""

    __tablename__ = "policy_decisions"
    __table_args__ = (
        CheckConstraint("policy_type IN ('rule', 'dqn')", name="policy_type"),
        CheckConstraint("role IN ('authoritative', 'shadow')", name="role"),
        CheckConstraint(
            "(policy_type = 'rule') = (role = 'authoritative')", name="rule_is_authoritative"
        ),
        CheckConstraint(
            "(policy_type = 'dqn') = (model_version_id IS NOT NULL)", name="dqn_model_version"
        ),
        CheckConstraint(DECISION_CHECK, name="decision"),
        CheckConstraint(DISRUPTIVE_CHECK, name="disruptive"),
        CheckConstraint("execution = 'recommendation_only'", name="recommendation_only"),
        CheckConstraint("jsonb_typeof(reason_codes) = 'array'", name="reason_codes_array"),
        CheckConstraint(
            "jsonb_typeof(constraint_violations) = 'array'", name="constraint_violations_array"
        ),
        CheckConstraint("jsonb_typeof(state) = 'object'", name="state_object"),
        Index(
            "uq_policy_decisions_anomaly_policy",
            "anomaly_result_id",
            "policy_type",
            "policy_version",
            unique=True,
        ),
        Index("ix_policy_decisions_host_policy_observed", "host_id", "policy_type", "observed_at"),
        Index(
            "ix_policy_decisions_threat_id",
            "threat_id",
            postgresql_where=text("threat_id IS NOT NULL"),
        ),
        # The response engine's intake: authoritative decisions with something to do.
        Index(
            "ix_policy_decisions_actionable",
            "created_at",
            "id",
            postgresql_where=text("policy_type = 'rule' AND decision <> 'no_action'"),
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    anomaly_result_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.anomaly_results.id", ondelete="RESTRICT")
    )
    threat_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("adis.threats.id", ondelete="RESTRICT")
    )
    host_id: Mapped[str] = mapped_column(String(255))
    observed_at: Mapped[datetime]
    policy_type: Mapped[str] = mapped_column(String(16))
    role: Mapped[str] = mapped_column(String(16))
    policy_version: Mapped[str] = mapped_column(String(255))
    model_version_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("adis.model_versions.id", ondelete="RESTRICT")
    )
    decision: Mapped[str] = mapped_column(String(32))
    disruptive: Mapped[bool] = mapped_column(Boolean)
    execution: Mapped[str] = mapped_column(String(32), server_default="recommendation_only")
    reason_codes: Mapped[list[str]] = mapped_column(JSONB)
    constraint_violations: Mapped[list[str]] = mapped_column(JSONB)
    state_version: Mapped[str] = mapped_column(String(64))
    state: Mapped[dict[str, Any]] = mapped_column(JSONB)
    trace_id: Mapped[str] = mapped_column(String(32))
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ExecutionEligibilityRecord(Base):
    """Whether an executor may act on one authoritative decision, and why not.

    ``eligible`` is true exactly for an active response (rate limit, honeypot, block,
    isolate) with no blocker, and an eligible decision always names the approved
    calibration it relied on (both enforced by CHECK).
    """

    __tablename__ = "execution_eligibility"
    __table_args__ = (
        CheckConstraint(DECISION_CHECK, name="decision"),
        CheckConstraint("jsonb_typeof(blockers) = 'array'", name="blockers_array"),
        CheckConstraint("jsonb_typeof(evidence) = 'object'", name="evidence_object"),
        CheckConstraint(
            f"eligible = (jsonb_array_length(blockers) = 0 AND decision IN {ACTIVE_RESPONSE_SQL})",
            name="eligible_without_blockers",
        ),
        CheckConstraint("NOT eligible OR calibration_id IS NOT NULL", name="eligible_calibrated"),
        Index(
            "ix_execution_eligibility_eligible",
            "created_at",
            postgresql_where=text("eligible"),
        ),
        Index("ix_execution_eligibility_anomaly_result_id", "anomaly_result_id"),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    decision_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.policy_decisions.id", ondelete="RESTRICT"), primary_key=True
    )
    anomaly_result_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.anomaly_results.id", ondelete="RESTRICT")
    )
    host_id: Mapped[str] = mapped_column(String(255))
    decision: Mapped[str] = mapped_column(String(32))
    eligible: Mapped[bool] = mapped_column(Boolean)
    blockers: Mapped[list[str]] = mapped_column(JSONB)
    calibration_id: Mapped[UUID | None] = mapped_column(
        ForeignKey("adis.detection_calibrations.id", ondelete="RESTRICT")
    )
    assessment_version: Mapped[str] = mapped_column(String(64))
    evidence: Mapped[dict[str, Any]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now())


class ClusterNoiseRecord(Base):
    """An anomaly a clustering run did not assign to any cluster (DBSCAN noise)."""

    __tablename__ = "cluster_noise"
    __table_args__ = (Index("ix_cluster_noise_anomaly_result_id", "anomaly_result_id"),)

    run_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.cluster_runs.id", ondelete="CASCADE"), primary_key=True
    )
    anomaly_result_id: Mapped[UUID] = mapped_column(
        ForeignKey("adis.anomaly_results.id", ondelete="RESTRICT"), primary_key=True
    )
