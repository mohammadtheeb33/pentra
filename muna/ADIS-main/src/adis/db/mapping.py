"""Turn validated ADIS events into database rows. Pure functions: no database access here.

Routing (the existing Kafka topics; no new topic is assumed):

    system_logs                          -> system_events
    auth_events,  category auth_events   -> authentication_events
    auth_events,  category user_behavior -> user_activity_events
    network_flows                        -> network_flows

Fields that have a column are moved out of metadata (no duplicate storage); the rest of the
collector's (already minimized) metadata is kept as JSON. Nothing is invented: a field the
event does not carry stays NULL.
"""

import hashlib
import hmac
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from adis.collectors.pcap.flows import TCP_FLAG_NAMES
from adis.common.schema import NormalizedSecurityEvent
from adis.kafka.topics import topic_for

TABLES = {
    "system_logs": "system_events",
    "auth_events": "authentication_events",
    "user_behavior": "user_activity_events",
    "network_flows": "network_flows",
}
KNOWN_SOURCE_TYPES = frozenset(
    {"windows_eventlog", "windows_security_log", "network_flow_collector", "pcap",
     "live_capture", "syslog"}
)  # fmt: skip
WINDOWS_SOURCES = frozenset({"windows_eventlog", "windows_security_log"})
EXPORTER_TYPES = {
    "netflow_v5": ("netflow", "5"),
    "netflow_v9": ("netflow", "9"),
    "ipfix": ("ipfix", "10"),
    "sflow_v5": ("sflow", "sflow5"),
}
AUTH_STATUS = {
    "logon_success": "success",
    "logon_failure": "failure",
    "logoff": "logoff",
    "logoff_requested": "logoff",
    "explicit_credential_logon": "explicit_credentials",
    "account_locked_out": "lockout",
}
# Keys never stored even if a collector was configured to send them (data minimization).
DROPPED_METADATA_KEYS = frozenset({"message"})

SYSTEM_PROMOTED = {"windows_channel", "windows_provider", "windows_event_id", "windows_record_id"}
AUTH_PROMOTED = {
    "windows_event_id", "logon_type", "failure_reason", "logon_id",
}  # fmt: skip
ACTIVITY_PROMOTED = {"derived_from_event_uid"}
FLOW_PROMOTED = {
    "flow_source", "source_port", "destination_port", "protocol_number", "ip_version",
    "packets", "bytes", "reverse_packets", "reverse_bytes", "direction_model",
    "flow_direction", "flow_start", "flow_end", "first_seen", "last_seen", "duration_seconds",
    "tcp_flags_value", "ingress_interface", "egress_interface", "vlan_id",
    "sampling_interval", "counts_are_sampled", "exporter_id", "exporter_address",
    "exporter_type", "export_protocol", "observation_domain_id", "flow_note",
    "packets_out", "packets_in", "bytes_out", "bytes_in", "duration_ms",
}  # fmt: skip
# Generic flow events (e.g. the gateway's documented example) name the protocol.
TRANSPORT_NUMBERS = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58, "sctp": 132, "gre": 47}


class MappingError(ValueError):
    """The event cannot be stored. ``category`` is a short, safe error name."""

    def __init__(self, category: str, message: str) -> None:
        super().__init__(message)
        self.category = category


@dataclass(frozen=True)
class SourceKey:
    source_name: str
    source_type: str
    hostname: str | None
    synthetic: bool = field(default=False, compare=False)


@dataclass(frozen=True)
class ExporterKey:
    exporter_identifier: str
    exporter_type: str
    protocol_version: str
    observation_domain_id: int | None
    exporter_ip: str | None = field(default=None, compare=False)
    monitored_interface: str | None = field(default=None, compare=False)
    synthetic: bool = field(default=False, compare=False)

    @property
    def exporter_name(self) -> str:
        name = f"{self.exporter_identifier} {self.exporter_type} {self.protocol_version}"
        if self.observation_domain_id is not None:
            name += f" domain {self.observation_domain_id}"
        return name


@dataclass
class MappedEvent:
    table: str
    row: dict[str, Any]
    source: SourceKey | None = None
    exporter: ExporterKey | None = None
    asset_hostname: str | None = None


Pseudonymizer = Callable[[str | None], tuple[str | None, str | None]]


def plain_accounts(account: str | None) -> tuple[str | None, str | None]:
    return (account, "plain") if account else (None, None)


def hmac_accounts(key: bytes) -> Pseudonymizer:
    """Keyed, stable pseudonyms: the same account always maps to the same value."""

    def pseudonymize(account: str | None) -> tuple[str | None, str | None]:
        if not account:
            return None, None
        digest = hmac.new(key, account.strip().lower().encode(), hashlib.sha256).hexdigest()
        return f"hmac:{digest}", "hmac_sha256"

    return pseudonymize


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return moment if moment.tzinfo else None


def _rest(metadata: Mapping[str, Any], promoted: set[str]) -> dict[str, Any]:
    return {
        key: value
        for key, value in metadata.items()
        if key not in promoted and key not in DROPPED_METADATA_KEYS
    }


def is_synthetic(event: NormalizedSecurityEvent) -> bool:
    """Test data is labelled at its origin (simulated exporters, adis-demo fixtures)."""
    return event.metadata.get("synthetic_test_data") is True


def _common(event: NormalizedSecurityEvent) -> dict[str, Any]:
    return {
        "event_uid": event.event_uid,
        "event_timestamp": event.timestamp,
        "data_origin": "synthetic" if is_synthetic(event) else "telemetry",
    }


def _source(event: NormalizedSecurityEvent) -> SourceKey:
    source_type = event.source if event.source in KNOWN_SOURCE_TYPES else "other"
    return SourceKey(
        f"{event.source}@{event.hostname}", source_type, event.hostname, is_synthetic(event)
    )


def map_event(
    event: NormalizedSecurityEvent, *, topic: str, pseudonymize: Pseudonymizer = plain_accounts
) -> MappedEvent:
    category = event.category.value
    if topic_for(event.category) != topic:
        raise MappingError(
            "routing_mismatch", f"category {category} does not belong on topic {topic}"
        )
    metadata = dict(event.metadata)
    if category == "system_logs":
        return _system_event(event, metadata)
    if category == "auth_events":
        return _auth_event(event, metadata, pseudonymize)
    if category == "user_behavior":
        return _user_activity(event, metadata, pseudonymize)
    return _flow(event, metadata)


def _system_event(event: NormalizedSecurityEvent, m: dict[str, Any]) -> MappedEvent:
    row = _common(event) | {
        "hostname": event.hostname,
        "operating_system": "windows" if event.source in WINDOWS_SOURCES else None,
        "channel": m.get("windows_channel"),
        "provider": m.get("windows_provider"),
        "event_id": _int(m.get("windows_event_id")),
        "event_record_id": _int(m.get("windows_record_id")),
        "severity": event.severity.value if event.severity else None,
        "event_type": event.event_type,
        "safe_event_metadata": _rest(m, SYSTEM_PROMOTED),
    }
    return MappedEvent("system_events", row, source=_source(event))


def _auth_event(
    event: NormalizedSecurityEvent, m: dict[str, Any], pseudonymize: Pseudonymizer
) -> MappedEvent:
    account, kind = pseudonymize(event.username)
    row = _common(event) | {
        "hostname": event.hostname,
        "event_id": _int(m.get("windows_event_id")),
        "event_type": event.event_type,
        "account_identifier": account,
        "account_identifier_kind": kind,
        "source_ip": str(event.source_ip) if event.source_ip else None,
        "logon_type": _int(m.get("logon_type")),
        "authentication_status": AUTH_STATUS.get(event.event_type, "other"),
        "failure_category": failure if isinstance(failure := m.get("failure_reason"), str)
        else None,
        "session_reference": str(m["logon_id"]) if m.get("logon_id") is not None else None,
        "metadata": _rest(m, AUTH_PROMOTED),
    }
    return MappedEvent("authentication_events", row, source=_source(event))


def _user_activity(
    event: NormalizedSecurityEvent, m: dict[str, Any], pseudonymize: Pseudonymizer
) -> MappedEvent:
    account, kind = pseudonymize(event.username)
    reference = m.get("derived_from_event_uid")
    row = _common(event) | {
        "hostname": event.hostname,
        "account_identifier": account,
        "account_identifier_kind": kind,
        "activity_type": event.event_type,
        "source_event_reference": reference if isinstance(reference, str) else None,
        "metadata": _rest(m, ACTIVITY_PROMOTED),
    }
    return MappedEvent(
        "user_activity_events", row, source=_source(event), asset_hostname=event.hostname
    )


def _tcp_flag_bits(m: Mapping[str, Any]) -> int | None:
    if (value := _int(m.get("tcp_flags_value"))) is not None:
        return value
    names = m.get("tcp_flags")
    if isinstance(names, list) and names:
        return sum(1 << TCP_FLAG_NAMES.index(n) for n in names if n in TCP_FLAG_NAMES)
    return None


def _flow(event: NormalizedSecurityEvent, m: dict[str, Any]) -> MappedEvent:
    if event.source_ip is None or event.destination_ip is None:
        raise MappingError("flow_without_addresses", "a flow needs source and destination IPs")
    protocol = _int(m.get("protocol_number"))
    if protocol is None and isinstance(m.get("transport"), str):
        protocol = TRANSPORT_NUMBERS.get(m["transport"].lower())
    if protocol is None:
        raise MappingError(
            "flow_without_protocol", "a flow needs metadata.protocol_number (or transport)"
        )
    flow_source = m.get("flow_source")
    if flow_source is None and event.source in ("pcap", "live_capture"):
        flow_source = "pcap_derived"  # packet captures are by definition pcap_derived
    if flow_source == "exporter":
        export_protocol = str(m.get("export_protocol"))
        if export_protocol not in EXPORTER_TYPES:
            raise MappingError("unknown_export_protocol", f"export_protocol {export_protocol!r}")
        exporter_type, version = EXPORTER_TYPES[export_protocol]
        domain = _int(m.get("observation_domain_id"))
        identifier = str(m.get("exporter_id") or event.hostname)
        exporter = ExporterKey(
            identifier, exporter_type, version, domain,
            exporter_ip=m.get("exporter_address"), synthetic=is_synthetic(event),
        )  # fmt: skip
        shown_domain = domain if domain is not None else "-"
        observation_point = f"{identifier}/{export_protocol}/{shown_domain}"
        reference = (
            f"{export_protocol}:{identifier}:domain={shown_domain}:seq={m.get('export_sequence')}"
        )
        start, end = _time(m.get("flow_start")), _time(m.get("flow_end"))
        sampling = _int(m.get("sampling_interval"))
        sampled = m.get("counts_are_sampled")
        sampled = sampled if isinstance(sampled, bool) else None
    elif flow_source == "pcap_derived":
        place = m.get("capture_file") or m.get("capture_interface")
        exporter = ExporterKey(
            event.hostname, "pcap_derived", event.source, None,
            monitored_interface=m.get("capture_interface"), synthetic=is_synthetic(event),
        )  # fmt: skip
        observation_point = f"{event.hostname}/{event.source}"
        reference = f"{event.source}:{place}" if place else event.source
        start, end = _time(m.get("first_seen")), _time(m.get("last_seen"))
        sampling, sampled = 1, False  # every captured packet was counted
    else:
        raise MappingError("unknown_flow_source", f"flow_source {flow_source!r}")

    packets, octets = _int(m.get("packets")) or 0, _int(m.get("bytes")) or 0
    reverse_packets, reverse_bytes = _int(m.get("reverse_packets")), _int(m.get("reverse_bytes"))
    directional = any(key in m for key in ("packets_out", "bytes_out", "packets_in", "bytes_in"))
    if directional and "packets" not in m and "bytes" not in m:
        # *_out = source -> destination, *_in = destination -> source
        packets, octets = _int(m.get("packets_out")) or 0, _int(m.get("bytes_out")) or 0
        reverse_packets, reverse_bytes = _int(m.get("packets_in")), _int(m.get("bytes_in"))
        m.setdefault("direction_model", "bidirectional")
    if "initiator_bytes" in m or "responder_bytes" in m:  # firewall-style counters
        if not packets and not octets:
            packets = _int(m.get("initiator_packets")) or 0
            octets = _int(m.get("initiator_bytes")) or 0
        if reverse_packets is None:
            reverse_packets = _int(m.get("responder_packets"))
        if reverse_bytes is None:
            reverse_bytes = _int(m.get("responder_bytes"))
    duration = m.get("duration_seconds")
    duration_ms = _int(m.get("duration_ms"))
    if isinstance(duration, int | float) and not isinstance(duration, bool) and duration >= 0:
        duration_ms = round(duration * 1000)
    direction = m.get("flow_direction")
    row = _common(event) | {
        "observation_point": observation_point,
        "flow_source": flow_source,
        "source_ip": str(event.source_ip),
        "destination_ip": str(event.destination_ip),
        "source_port": _int(m.get("source_port")),
        "destination_port": _int(m.get("destination_port")),
        "protocol": protocol,
        "ip_version": event.source_ip.version,
        "packets": packets,
        "bytes": octets,
        "reverse_packets": reverse_packets,
        "reverse_bytes": reverse_bytes,
        "direction_model": "bidirectional"
        if m.get("direction_model") == "bidirectional"
        else "unidirectional",
        "flow_direction": direction if direction in ("ingress", "egress") else None,
        "flow_start": start,
        "flow_end": end,
        "duration_ms": duration_ms,
        "tcp_flags": _tcp_flag_bits(m) if protocol == 6 else None,
        "ingress_interface": _int(m.get("ingress_interface")),
        "egress_interface": _int(m.get("egress_interface")),
        "vlan_id": _int(m.get("vlan_id")),
        "sampling_rate": sampling,
        "counts_are_sampled": sampled,
        "original_flow_reference": reference,
        "metadata": _rest(m, FLOW_PROMOTED),
    }
    return MappedEvent("network_flows", row, source=_source(event), exporter=exporter)
