"""The append-only audit trail of responses and immune memory (``adis.audit_log``).

Triggers refuse every ``UPDATE``, and refuse ``DELETE`` and ``TRUNCATE`` unless the
session sets ``adis.audit_retention = 'on'`` (the retention hook). Rows carry the ids of
the whole lineage but no foreign keys: an audit record must outlive the retention of the
rows it describes. ``seq`` orders entries in insertion order.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, Identity, Index, String, func, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base

RESOURCE_CHECK = (
    "resource_type IN ('response', 'approval', 'alert', 'configuration', 'immune_memory', "
    "'control_job', 'network', 'workspace')"
)


class AuditLogRecord(Base):
    """One audited event: actor, resource, lineage ids, state change and safe metadata."""

    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint("actor_type IN ('system', 'operator')", name="actor_type"),
        CheckConstraint(
            "(actor_type = 'system') = (actor_id LIKE 'system:%')", name="actor_consistent"
        ),
        CheckConstraint("event_type ~ '^[a-z_]+\\.[a-z_]+$'", name="event_type_format"),
        CheckConstraint(RESOURCE_CHECK, name="resource_type"),
        CheckConstraint(
            "before_state IS NULL OR jsonb_typeof(before_state) = 'object'", name="before_object"
        ),
        CheckConstraint(
            "after_state IS NULL OR jsonb_typeof(after_state) = 'object'", name="after_object"
        ),
        CheckConstraint("jsonb_typeof(metadata) = 'object'", name="metadata_object"),
        Index("uq_audit_log_seq", "seq", unique=True),
        Index(
            "ix_audit_log_response_seq",
            "response_id",
            "seq",
            postgresql_where=text("response_id IS NOT NULL"),
        ),
        Index("ix_audit_log_event_type_occurred", "event_type", "occurred_at"),
        Index("ix_audit_log_trace_id", "trace_id", postgresql_where=text("trace_id IS NOT NULL")),
        Index(
            "ix_audit_log_decision_id",
            "decision_id",
            postgresql_where=text("decision_id IS NOT NULL"),
        ),
    )
    __mapper_args__ = {"eager_defaults": True}  # noqa: RUF012 - SQLAlchemy declarative API

    id: Mapped[UUID] = mapped_column(primary_key=True)
    seq: Mapped[int] = mapped_column(BigInteger, Identity(always=True))
    occurred_at: Mapped[datetime] = mapped_column(server_default=func.now())
    actor_type: Mapped[str] = mapped_column(String(16))
    actor_id: Mapped[str] = mapped_column(String(255))
    event_type: Mapped[str] = mapped_column(String(64))
    resource_type: Mapped[str] = mapped_column(String(32))
    resource_id: Mapped[str] = mapped_column(String(128))
    request_id: Mapped[str | None] = mapped_column(String(128))
    trace_id: Mapped[str | None] = mapped_column(String(32))
    threat_id: Mapped[UUID | None]
    decision_id: Mapped[UUID | None]
    response_id: Mapped[UUID | None]
    host_id: Mapped[str | None] = mapped_column(String(255))
    before_state: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    after_state: Mapped[dict[str, Any] | None] = mapped_column(JSONB(none_as_null=True))
    event_metadata: Mapped[dict[str, Any]] = mapped_column("metadata", JSONB)
    config_version: Mapped[str | None] = mapped_column(String(64))
