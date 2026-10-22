"""SQLAlchemy 2.x models of the ADIS Phase 1 database (PostgreSQL schema ``adis``).

Design decisions (proposed for ADIS; the specification documents no Phase 1 database):

* Large time-series tables (network_flows, system_events, authentication_events,
  user_activity_events, collector_health) are partitioned by month on their event time. A
  unique key must contain the partition key, so duplicates are prevented with
  UNIQUE (event_uid, event_timestamp): event_uid and its timestamp are deterministic, so a
  re-delivered event always collides with its first copy.
* Addresses use inet/cidr/macaddr, counters BIGINT, times timestamptz (sessions run in UTC).
* Status-like fields are text with CHECK constraints (easier to extend in a migration than
  PostgreSQL enum types).
* data_origin labels every row: telemetry/configured/observed rows vs. synthetic seed data.
* Foreign keys only where the relationship is reliable: flows -> exporter (always known),
  flows -> segment (nullable; most external addresses are in no segment), assets -> segment.
  User activity points to its authentication event by event_uid without a foreign key,
  because that event may be stored later, elsewhere or not at all.
"""

from datetime import datetime
from typing import Any
from uuid import UUID

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    MetaData,
    SmallInteger,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CIDR, INET, JSONB, MACADDR
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

SCHEMA = "adis"
NAMING_CONVENTION = {
    "pk": "pk_%(table_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "ix": "ix_%(table_name)s_%(column_0_name)s",
}

SEGMENT_TYPES = ("students", "faculty", "administration", "servers", "monitoring", "other")
DEVICE_TYPES = (
    "workstation", "laptop", "server", "router", "switch", "firewall", "access_point",
    "printer", "iot", "virtual_machine", "other", "unknown",
)  # fmt: skip
ASSET_STATUSES = ("active", "inactive", "retired", "unknown")
EXPORTER_TYPES = ("netflow", "ipfix", "sflow", "pcap_derived")
OPERATIONAL_STATUSES = ("active", "stale", "inactive", "unknown")
SOURCE_TYPES = (
    "windows_eventlog", "windows_security_log", "network_flow_collector", "pcap",
    "live_capture", "syslog", "other",
)  # fmt: skip
HEALTH_STATUSES = ("healthy", "degraded", "down", "unknown")
AUTH_STATUSES = ("success", "failure", "logoff", "explicit_credentials", "lockout", "other")
PROCESSING_STATUSES = ("stored", "duplicate", "rejected", "failed")
SEVERITIES = ("informational", "low", "medium", "high", "critical")
REFERENCE_ORIGINS = ("configured", "observed", "synthetic")
EVENT_ORIGINS = ("telemetry", "synthetic")
PARTITIONED_TABLES = (
    "network_flows", "system_events", "authentication_events", "user_activity_events",
    "collector_health",
)  # fmt: skip
RETENTION_TABLES = (
    *PARTITIONED_TABLES, "flow_summaries", "ingestion_history", "processing_errors",
)  # fmt: skip


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _jsonb(name: str | None = None) -> Any:
    """A JSON object column; ``name`` sets the SQL name (the attribute "metadata" is reserved)."""
    if name:
        return mapped_column(name, JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    return mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))


def _now() -> Any:
    return mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())


class Base(DeclarativeBase):
    metadata = MetaData(schema=SCHEMA, naming_convention=NAMING_CONVENTION)
    type_annotation_map = {datetime: DateTime(timezone=True)}


class TimestampedMixin:
    created_at: Mapped[datetime] = _now()
    updated_at: Mapped[datetime] = _now()


# --- Inventory and configuration ------------------------------------------------------------


class NetworkSegment(TimestampedMixin, Base):
    __tablename__ = "network_segments"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    name: Mapped[str] = mapped_column(Text, unique=True)
    subnet_cidr: Mapped[Any] = mapped_column(CIDR, unique=True)
    segment_type: Mapped[str] = mapped_column(Text)
    vlan_id: Mapped[int | None] = mapped_column(Integer)
    description: Mapped[str] = mapped_column(Text, server_default="")
    data_origin: Mapped[str] = mapped_column(Text, server_default="configured")

    assets: Mapped[list["NetworkAsset"]] = relationship(back_populates="segment")
    exporters: Mapped[list["NetworkExporter"]] = relationship(back_populates="segment")

    __table_args__ = (
        CheckConstraint(_in("segment_type", SEGMENT_TYPES), name="segment_type"),
        CheckConstraint("vlan_id BETWEEN 1 AND 4094", name="vlan_id"),
        CheckConstraint(_in("data_origin", REFERENCE_ORIGINS), name="data_origin"),
        Index(
            "ix_network_segments_subnet_gist",
            "subnet_cidr",
            postgresql_using="gist",
            postgresql_ops={"subnet_cidr": "inet_ops"},
        ),
    )


class NetworkAsset(TimestampedMixin, Base):
    """A device. Its IP address is only the latest known one: see asset_addresses."""

    __tablename__ = "network_assets"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    # Stable identity chosen by the inventory source, e.g. "inventory:LAB-PC-014" or
    # "mac:02:42:ac:11:00:02". Never an IP address alone.
    asset_identifier: Mapped[str] = mapped_column(Text, unique=True)
    hostname: Mapped[str | None] = mapped_column(Text)
    ip_address: Mapped[Any | None] = mapped_column(INET)
    mac_address: Mapped[Any | None] = mapped_column(MACADDR)
    device_type: Mapped[str] = mapped_column(Text, server_default="unknown")
    segment_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_segments.id", ondelete="SET NULL")
    )
    operating_system: Mapped[str | None] = mapped_column(Text)
    first_seen: Mapped[datetime] = _now()
    last_seen: Mapped[datetime] = _now()
    asset_status: Mapped[str] = mapped_column(Text, server_default="unknown")
    metadata_: Mapped[dict[str, Any]] = _jsonb("metadata")
    data_origin: Mapped[str] = mapped_column(Text, server_default="configured")

    segment: Mapped[NetworkSegment | None] = relationship(back_populates="assets")
    addresses: Mapped[list["AssetAddress"]] = relationship(
        back_populates="asset", cascade="all, delete-orphan"
    )

    __table_args__ = (
        CheckConstraint(_in("device_type", DEVICE_TYPES), name="device_type"),
        CheckConstraint(_in("asset_status", ASSET_STATUSES), name="asset_status"),
        CheckConstraint(_in("data_origin", REFERENCE_ORIGINS), name="data_origin"),
        CheckConstraint("last_seen >= first_seen", name="seen_order"),
        Index("ix_network_assets_ip_address", "ip_address"),
        Index("ix_network_assets_hostname", "hostname"),
        Index("ix_network_assets_segment_id", "segment_id"),
        Index("ix_network_assets_mac_address", "mac_address"),
    )


class AssetAddress(Base):
    """Every address an asset was observed with (DHCP changes, several interfaces)."""

    __tablename__ = "asset_addresses"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("network_assets.id", ondelete="CASCADE"))
    ip_address: Mapped[Any] = mapped_column(INET)
    mac_address: Mapped[Any | None] = mapped_column(MACADDR)
    first_seen: Mapped[datetime] = _now()
    last_seen: Mapped[datetime] = _now()
    observation_source: Mapped[str] = mapped_column(Text, server_default="inventory")

    asset: Mapped[NetworkAsset] = relationship(back_populates="addresses")

    __table_args__ = (
        UniqueConstraint("asset_id", "ip_address", name="uq_asset_addresses_asset_ip"),
        CheckConstraint("last_seen >= first_seen", name="seen_order"),
        Index("ix_asset_addresses_ip_address", "ip_address"),
    )


class NetworkExporter(TimestampedMixin, Base):
    """An observation point: one exporting device (or capture sensor) and observation domain.

    exporter_type keeps NetFlow/IPFIX/sFlow exporters apart from ADIS's own pcap_derived flows.
    """

    __tablename__ = "network_exporters"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    exporter_name: Mapped[str] = mapped_column(Text, unique=True)
    exporter_ip: Mapped[Any | None] = mapped_column(INET)
    exporter_type: Mapped[str] = mapped_column(Text)
    exporter_identifier: Mapped[str] = mapped_column(Text)  # collector id / sensor name
    protocol_version: Mapped[str] = mapped_column(Text)  # "5", "9", "10", "sflow5", "pcap"...
    observation_domain_id: Mapped[int | None] = mapped_column(BigInteger)
    monitored_interface: Mapped[str | None] = mapped_column(Text)
    network_segment_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_segments.id", ondelete="SET NULL")
    )
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    operational_status: Mapped[str] = mapped_column(Text, server_default="unknown")
    metadata_: Mapped[dict[str, Any]] = _jsonb("metadata")
    data_origin: Mapped[str] = mapped_column(Text, server_default="observed")

    segment: Mapped[NetworkSegment | None] = relationship(back_populates="exporters")

    __table_args__ = (
        UniqueConstraint(
            "exporter_identifier",
            "exporter_type",
            "protocol_version",
            "observation_domain_id",
            name="uq_network_exporters_observation_point",
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint(_in("exporter_type", EXPORTER_TYPES), name="exporter_type"),
        CheckConstraint(_in("operational_status", OPERATIONAL_STATUSES), name="status"),
        CheckConstraint(_in("data_origin", REFERENCE_ORIGINS), name="data_origin"),
    )


class CollectionSource(TimestampedMixin, Base):
    """A collector instance that produced events (source + host it ran on)."""

    __tablename__ = "collection_sources"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    source_name: Mapped[str] = mapped_column(Text, unique=True)
    source_type: Mapped[str] = mapped_column(Text)
    hostname: Mapped[str | None] = mapped_column(Text)
    configuration_reference: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    health_status: Mapped[str] = mapped_column(Text, server_default="unknown")
    data_origin: Mapped[str] = mapped_column(Text, server_default="observed")

    __table_args__ = (
        CheckConstraint(_in("source_type", SOURCE_TYPES), name="source_type"),
        CheckConstraint(_in("health_status", HEALTH_STATUSES), name="health_status"),
        CheckConstraint(_in("data_origin", REFERENCE_ORIGINS), name="data_origin"),
    )


# --- Partitioned event tables ---------------------------------------------------------------


def _partitioned(column: str = "event_timestamp") -> dict[str, str]:
    return {"postgresql_partition_by": f"RANGE ({column})"}


class NetworkFlow(Base):
    """One flow record from an exporter (NetFlow/IPFIX/sFlow) or derived from packets.

    Each record is kept as reported: two exporters that saw the same conversation give two
    rows (different exporter_id and event_uid). Overlap is resolved only in flow_summaries.
    """

    __tablename__ = "network_flows"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    event_timestamp: Mapped[datetime] = mapped_column(primary_key=True)
    event_uid: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True))
    exporter_id: Mapped[int] = mapped_column(
        ForeignKey("network_exporters.id", ondelete="RESTRICT")
    )
    observation_point: Mapped[str] = mapped_column(Text)
    flow_source: Mapped[str] = mapped_column(Text)  # exporter | pcap_derived
    source_ip: Mapped[Any] = mapped_column(INET)
    destination_ip: Mapped[Any] = mapped_column(INET)
    source_port: Mapped[int | None] = mapped_column(Integer)
    destination_port: Mapped[int | None] = mapped_column(Integer)
    protocol: Mapped[int] = mapped_column(SmallInteger)
    ip_version: Mapped[int] = mapped_column(SmallInteger)
    packets: Mapped[int] = mapped_column(BigInteger)
    bytes: Mapped[int] = mapped_column(BigInteger)
    reverse_packets: Mapped[int | None] = mapped_column(BigInteger)
    reverse_bytes: Mapped[int | None] = mapped_column(BigInteger)
    direction_model: Mapped[str] = mapped_column(Text, server_default="unidirectional")
    flow_direction: Mapped[str | None] = mapped_column(Text)  # ingress | egress at exporter
    flow_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    flow_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int | None] = mapped_column(BigInteger)
    tcp_flags: Mapped[int | None] = mapped_column(SmallInteger)
    ingress_interface: Mapped[int | None] = mapped_column(BigInteger)
    egress_interface: Mapped[int | None] = mapped_column(BigInteger)
    vlan_id: Mapped[int | None] = mapped_column(Integer)
    sampling_rate: Mapped[int | None] = mapped_column(Integer)  # 1-in-N; NULL = unknown
    counts_are_sampled: Mapped[bool | None] = mapped_column(Boolean)
    source_segment_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_segments.id", ondelete="SET NULL")
    )
    destination_segment_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_segments.id", ondelete="SET NULL")
    )
    original_flow_reference: Mapped[str | None] = mapped_column(Text)
    metadata_: Mapped[dict[str, Any]] = _jsonb("metadata")
    ingested_at: Mapped[datetime] = _now()
    data_origin: Mapped[str] = mapped_column(Text, server_default="telemetry")

    exporter: Mapped[NetworkExporter] = relationship()
    source_segment: Mapped[NetworkSegment | None] = relationship(foreign_keys=[source_segment_id])
    destination_segment: Mapped[NetworkSegment | None] = relationship(
        foreign_keys=[destination_segment_id]
    )

    __table_args__ = (
        UniqueConstraint("event_uid", "event_timestamp", name="uq_network_flows_event"),
        CheckConstraint("packets >= 0 AND bytes >= 0", name="counters"),
        CheckConstraint(
            "coalesce(reverse_packets, 0) >= 0 AND coalesce(reverse_bytes, 0) >= 0",
            name="reverse_counters",
        ),
        CheckConstraint("source_port BETWEEN 0 AND 65535", name="source_port"),
        CheckConstraint("destination_port BETWEEN 0 AND 65535", name="destination_port"),
        CheckConstraint("protocol BETWEEN 0 AND 255", name="protocol"),
        CheckConstraint("ip_version IN (4, 6)", name="ip_version"),
        CheckConstraint("duration_ms >= 0", name="duration"),
        CheckConstraint("sampling_rate >= 1", name="sampling_rate"),
        CheckConstraint("vlan_id BETWEEN 0 AND 4095", name="vlan_id"),
        CheckConstraint(_in("flow_source", ("exporter", "pcap_derived")), name="flow_source"),
        CheckConstraint(
            _in("direction_model", ("unidirectional", "bidirectional")), name="direction_model"
        ),
        CheckConstraint(_in("flow_direction", ("ingress", "egress")), name="flow_direction"),
        CheckConstraint(_in("data_origin", EVENT_ORIGINS), name="data_origin"),
        Index("ix_network_flows_event_timestamp", "event_timestamp"),
        Index("ix_network_flows_source_ip", "source_ip", "event_timestamp"),
        Index("ix_network_flows_destination_ip", "destination_ip", "event_timestamp"),
        Index("ix_network_flows_exporter", "exporter_id", "event_timestamp"),
        Index("ix_network_flows_source_segment", "source_segment_id", "event_timestamp"),
        Index("ix_network_flows_destination_segment", "destination_segment_id", "event_timestamp"),
        Index("ix_network_flows_protocol_port", "protocol", "destination_port"),
        _partitioned(),
    )


class SystemEvent(Base):
    """A Windows System/Application (or other OS) event; only the collector's filtered fields."""

    __tablename__ = "system_events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    event_timestamp: Mapped[datetime] = mapped_column(primary_key=True)
    event_uid: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True))
    hostname: Mapped[str] = mapped_column(Text)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("collection_sources.id", ondelete="SET NULL")
    )
    operating_system: Mapped[str | None] = mapped_column(Text)
    channel: Mapped[str | None] = mapped_column(Text)
    provider: Mapped[str | None] = mapped_column(Text)
    event_id: Mapped[int | None] = mapped_column(Integer)
    event_record_id: Mapped[int | None] = mapped_column(BigInteger)
    severity: Mapped[str | None] = mapped_column(Text)
    event_type: Mapped[str] = mapped_column(Text)
    safe_event_metadata: Mapped[dict[str, Any]] = _jsonb()
    ingested_at: Mapped[datetime] = _now()
    data_origin: Mapped[str] = mapped_column(Text, server_default="telemetry")

    source: Mapped[CollectionSource | None] = relationship()

    __table_args__ = (
        UniqueConstraint("event_uid", "event_timestamp", name="uq_system_events_event"),
        CheckConstraint("event_id BETWEEN 0 AND 65535", name="event_id"),
        CheckConstraint("event_record_id >= 0", name="event_record_id"),
        CheckConstraint(_in("severity", SEVERITIES), name="severity"),
        CheckConstraint(_in("data_origin", EVENT_ORIGINS), name="data_origin"),
        Index("ix_system_events_event_timestamp", "event_timestamp"),
        Index("ix_system_events_hostname", "hostname", "event_timestamp"),
        Index("ix_system_events_event_id", "event_id", "event_timestamp"),
        Index("ix_system_events_event_type", "event_type", "event_timestamp"),
        _partitioned(),
    )


class AuthenticationEvent(Base):
    """Logon/logoff metadata. Never passwords, hashes or tokens (rejected at the gateway)."""

    __tablename__ = "authentication_events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    event_timestamp: Mapped[datetime] = mapped_column(primary_key=True)
    event_uid: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True))
    hostname: Mapped[str] = mapped_column(Text)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("collection_sources.id", ondelete="SET NULL")
    )
    event_id: Mapped[int | None] = mapped_column(Integer)
    event_type: Mapped[str] = mapped_column(Text)
    account_identifier: Mapped[str | None] = mapped_column(Text)
    account_identifier_kind: Mapped[str | None] = mapped_column(Text)  # plain | hmac_sha256
    source_ip: Mapped[Any | None] = mapped_column(INET)
    logon_type: Mapped[int | None] = mapped_column(SmallInteger)
    authentication_status: Mapped[str] = mapped_column(Text)
    failure_category: Mapped[str | None] = mapped_column(Text)
    session_reference: Mapped[str | None] = mapped_column(Text)
    metadata_: Mapped[dict[str, Any]] = _jsonb("metadata")
    ingested_at: Mapped[datetime] = _now()
    data_origin: Mapped[str] = mapped_column(Text, server_default="telemetry")

    __table_args__ = (
        UniqueConstraint("event_uid", "event_timestamp", name="uq_authentication_events_event"),
        CheckConstraint("event_id BETWEEN 0 AND 65535", name="event_id"),
        CheckConstraint(_in("authentication_status", AUTH_STATUSES), name="status"),
        CheckConstraint(
            _in("account_identifier_kind", ("plain", "hmac_sha256")), name="account_kind"
        ),
        CheckConstraint(_in("data_origin", EVENT_ORIGINS), name="data_origin"),
        Index("ix_authentication_events_event_timestamp", "event_timestamp"),
        Index("ix_authentication_events_hostname", "hostname", "event_timestamp"),
        Index("ix_authentication_events_event_id", "event_id", "event_timestamp"),
        Index("ix_authentication_events_source_ip", "source_ip", "event_timestamp"),
        Index("ix_authentication_events_account", "account_identifier", "event_timestamp"),
        Index("ix_authentication_events_status", "authentication_status", "event_timestamp"),
        _partitioned(),
    )


class UserActivityEvent(Base):
    """Session start/end metadata derived from logon/logoff events (not surveillance)."""

    __tablename__ = "user_activity_events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    event_timestamp: Mapped[datetime] = mapped_column(primary_key=True)
    event_uid: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True))
    hostname: Mapped[str] = mapped_column(Text)
    asset_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_assets.id", ondelete="SET NULL")
    )
    account_identifier: Mapped[str | None] = mapped_column(Text)
    account_identifier_kind: Mapped[str | None] = mapped_column(Text)
    activity_type: Mapped[str] = mapped_column(Text)
    # event_uid of the authentication event it was derived from (no foreign key, see above)
    source_event_reference: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True))
    metadata_: Mapped[dict[str, Any]] = _jsonb("metadata")
    ingested_at: Mapped[datetime] = _now()
    data_origin: Mapped[str] = mapped_column(Text, server_default="telemetry")

    asset: Mapped[NetworkAsset | None] = relationship()

    __table_args__ = (
        UniqueConstraint("event_uid", "event_timestamp", name="uq_user_activity_events_event"),
        CheckConstraint(
            _in("account_identifier_kind", ("plain", "hmac_sha256")), name="account_kind"
        ),
        CheckConstraint(_in("data_origin", EVENT_ORIGINS), name="data_origin"),
        Index("ix_user_activity_events_event_timestamp", "event_timestamp"),
        Index("ix_user_activity_events_account", "account_identifier", "event_timestamp"),
        Index("ix_user_activity_events_source_event", "source_event_reference"),
        _partitioned(),
    )


class CollectorHealth(Base):
    __tablename__ = "collector_health"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    observed_at: Mapped[datetime] = mapped_column(primary_key=True)
    collector_name: Mapped[str] = mapped_column(Text)
    collector_type: Mapped[str] = mapped_column(Text)
    records_received: Mapped[int] = mapped_column(BigInteger, server_default="0")
    records_validated: Mapped[int] = mapped_column(BigInteger, server_default="0")
    records_published: Mapped[int] = mapped_column(BigInteger, server_default="0")
    records_rejected: Mapped[int] = mapped_column(BigInteger, server_default="0")
    records_dropped: Mapped[int] = mapped_column(BigInteger, server_default="0")
    last_successful_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    health_status: Mapped[str] = mapped_column(Text, server_default="unknown")
    error_summary: Mapped[str | None] = mapped_column(Text)  # counts and categories only
    details: Mapped[dict[str, Any]] = _jsonb()

    __table_args__ = (
        CheckConstraint(_in("health_status", HEALTH_STATUSES), name="health_status"),
        CheckConstraint(
            "records_received >= 0 AND records_validated >= 0 AND records_published >= 0 "
            "AND records_rejected >= 0 AND records_dropped >= 0",
            name="counters",
        ),
        Index("ix_collector_health_collector", "collector_name", "observed_at"),
        _partitioned("observed_at"),
    )


# --- Processing bookkeeping and aggregates ---------------------------------------------------


class IngestionHistory(Base):
    """One row per Kafka record handled by the database consumer (replay-safe)."""

    __tablename__ = "ingestion_history"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("collection_sources.id", ondelete="SET NULL")
    )
    kafka_topic: Mapped[str] = mapped_column(Text)
    kafka_partition: Mapped[int] = mapped_column(Integer)
    kafka_offset: Mapped[int] = mapped_column(BigInteger)
    event_uid: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True))
    event_category: Mapped[str | None] = mapped_column(Text)
    processing_status: Mapped[str] = mapped_column(Text)
    processing_timestamp: Mapped[datetime] = _now()
    retry_count: Mapped[int] = mapped_column(Integer, server_default="0")
    error_category: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (
        UniqueConstraint(
            "kafka_topic", "kafka_partition", "kafka_offset", name="uq_ingestion_history_record"
        ),
        CheckConstraint(_in("processing_status", PROCESSING_STATUSES), name="status"),
        CheckConstraint("kafka_partition >= 0 AND kafka_offset >= 0", name="position"),
        CheckConstraint("retry_count >= 0", name="retry_count"),
        Index("ix_ingestion_history_event_uid", "event_uid"),
        Index("ix_ingestion_history_processed", "processing_timestamp"),
        Index("ix_ingestion_history_status", "processing_status", "processing_timestamp"),
    )


class FlowSummary(Base):
    """Windowed traffic statistics. Overlapping observations are counted once."""

    __tablename__ = "flow_summaries"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    aggregation_interval: Mapped[int] = mapped_column(Integer)  # seconds: 60, 300
    scope: Mapped[str] = mapped_column(Text)  # network | segment | exporter
    segment_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_segments.id", ondelete="CASCADE")
    )
    exporter_id: Mapped[int | None] = mapped_column(
        ForeignKey("network_exporters.id", ondelete="CASCADE")
    )
    flow_count: Mapped[int] = mapped_column(BigInteger)
    packet_count: Mapped[int] = mapped_column(BigInteger)  # as exported
    byte_count: Mapped[int] = mapped_column(BigInteger)
    estimated_packet_count: Mapped[int] = mapped_column(BigInteger)  # scaled by sampling
    estimated_byte_count: Mapped[int] = mapped_column(BigInteger)
    unique_source_count: Mapped[int] = mapped_column(Integer)
    unique_destination_count: Mapped[int] = mapped_column(Integer)
    protocol_statistics: Mapped[dict[str, Any]] = _jsonb()
    aggregation_metadata: Mapped[dict[str, Any]] = _jsonb()
    calculated_at: Mapped[datetime] = _now()
    # Summaries are computed separately for real telemetry and synthetic test data.
    data_origin: Mapped[str] = mapped_column(Text, server_default="telemetry")

    segment: Mapped[NetworkSegment | None] = relationship()
    exporter: Mapped[NetworkExporter | None] = relationship()

    __table_args__ = (
        UniqueConstraint(
            "window_start",
            "aggregation_interval",
            "scope",
            "segment_id",
            "exporter_id",
            "data_origin",
            name="uq_flow_summaries_window",
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint(_in("data_origin", EVENT_ORIGINS), name="data_origin"),
        CheckConstraint("aggregation_interval > 0", name="interval"),
        CheckConstraint("window_end > window_start", name="window"),
        CheckConstraint(_in("scope", ("network", "segment", "exporter")), name="scope"),
        CheckConstraint(
            "(scope = 'network' AND segment_id IS NULL AND exporter_id IS NULL) OR "
            "(scope = 'segment' AND segment_id IS NOT NULL AND exporter_id IS NULL) OR "
            "(scope = 'exporter' AND exporter_id IS NOT NULL AND segment_id IS NULL)",
            name="scope_keys",
        ),
        CheckConstraint(
            "flow_count >= 0 AND packet_count >= 0 AND byte_count >= 0", name="counters"
        ),
        Index("ix_flow_summaries_window_start", "window_start", "aggregation_interval"),
        Index("ix_flow_summaries_segment", "segment_id", "window_start"),
        Index("ix_flow_summaries_exporter", "exporter_id", "window_start"),
    )


class ProcessingError(Base):
    """A record that could not be stored. Only safe details: never the full event payload."""

    __tablename__ = "processing_errors"

    id: Mapped[int] = mapped_column(BigInteger, Identity(), primary_key=True)
    source_id: Mapped[int | None] = mapped_column(
        ForeignKey("collection_sources.id", ondelete="SET NULL")
    )
    event_uid: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True))
    error_category: Mapped[str] = mapped_column(Text)
    safe_error_details: Mapped[dict[str, Any]] = _jsonb()
    occurred_at: Mapped[datetime] = _now()
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        Index("ix_processing_errors_occurred_at", "occurred_at"),
        Index("ix_processing_errors_category", "error_category", "occurred_at"),
        Index(
            "ix_processing_errors_unresolved",
            "occurred_at",
            postgresql_where=text("resolved_at IS NULL"),
        ),
    )


TABLE_COMMENTS = {
    "network_segments": "Configured network segments (subnet, VLAN, purpose).",
    "network_assets": "Devices; an IP address is not an identity (see asset_addresses).",
    "asset_addresses": "Every address an asset was observed with (DHCP history).",
    "network_exporters": "Observation points: NetFlow/IPFIX/sFlow exporters and pcap_derived "
    "sensors, per observation domain.",
    "network_flows": "Flow records as exported or derived; one row per exporter record. "
    "Partitioned by month on event_timestamp.",
    "system_events": "Windows System/Application and other OS events (filtered fields only).",
    "authentication_events": "Logon/logoff metadata; never credentials.",
    "user_activity_events": "Session start/end metadata derived from authentication events.",
    "collection_sources": "Collector instances that produced events.",
    "ingestion_history": "One row per Kafka record handled by the database consumer.",
    "flow_summaries": "Windowed traffic statistics; overlapping observations counted once.",
    "collector_health": "Periodic collector and consumer health counters.",
    "processing_errors": "Records that could not be stored; safe details only, no payload.",
    "retention_policies": "Retention settings; nothing is deleted unless enabled and approved.",
}


class RetentionPolicy(Base):
    """How long each table keeps data. Nothing is deleted until a policy is enabled AND approved."""

    __tablename__ = "retention_policies"

    table_name: Mapped[str] = mapped_column(Text, primary_key=True)
    retain_days: Mapped[int | None] = mapped_column(Integer)
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    approved_by: Mapped[str | None] = mapped_column(Text)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    notes: Mapped[str] = mapped_column(Text, server_default="")
    updated_at: Mapped[datetime] = _now()

    __table_args__ = (
        CheckConstraint(_in("table_name", RETENTION_TABLES), name="table_name"),
        CheckConstraint("retain_days >= 1", name="retain_days"),
        CheckConstraint(
            "NOT enabled OR (retain_days IS NOT NULL AND approved_by IS NOT NULL "
            "AND approved_at IS NOT NULL)",
            name="approval",
        ),
    )


for _table in Base.metadata.tables.values():
    _table.comment = TABLE_COMMENTS[_table.name]
