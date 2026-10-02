"""Phase 5 records: immune memory (docs/IMMUNE_MEMORY.md).

- ``threat_fingerprints``: the behavior fingerprint of each threat, taken from its opening
  anomaly; one row per threat and fingerprint scheme (type and version), append-only.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import CheckConstraint, ForeignKey, Index, SmallInteger, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from packages.database.base import Base

FINGERPRINT_TYPE_CHECK = "fingerprint_type IN ('behavior')"
FINGERPRINT_FORMAT_CHECK = "fingerprint ~ '^[0-9a-f]{64}$'"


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
