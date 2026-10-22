"""Flow normalization: GoFlow2 JSON records -> ADIS SecurityEvent payloads (network_flows).

GoFlow2 decodes NetFlow v5/v9, IPFIX and sFlow and prints one JSON object per flow record (with
``deploy/goflow2/adis-mapping.yaml``). This module turns such a record into the body of an ADIS
event:

    category: network_flows   source: network_flow_collector   event_type: network_flow
    hostname = metadata.exporter_id = the configured name of the exporting device

Rules:

* Nothing is invented. GoFlow2 prints its standard fields even when the exporter did not send
  them (as 0); those zeros are not copied (an interface, VLAN or TCP-flag value of 0 is left
  out). Fields from the mapping file appear only when the exporter sent them, which tells
  whether flow start/end times were really reported.
* Counts are exactly as exported. Sampled counts stay sampled: ``sampling_interval`` and
  ``counts_are_sampled`` say how to read them; no estimate is stored in the event.
* Unidirectional records (NetFlow v5/v9, most IPFIX) and bidirectional ones (RFC 5103 reverse
  counters, firewall initiator/responder counters) are labelled ``direction_model``.
* Times are UTC. ``observation_time`` is when the collector received the export.
"""

import ipaddress
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid5

from adis.collectors.pcap.flows import TCP_FLAG_NAMES
from adis.collectors.pcap.mapping import TRANSPORT_NAMES
from adis.common.schema import EventCategory

SOURCE = "network_flow_collector"
EVENT_TYPE = "network_flow"
FLOW_SOURCE = "exporter"
FLOW_NOTE = (
    "Flow record exported by a network device (NetFlow/IPFIX/sFlow) and decoded by GoFlow2. "
    "Counts are as exported; see sampling_interval."
)
# Fixed namespace: the same exported record always gets the same event_uid, so a record that
# arrives twice (or is replayed) is a recognisable duplicate.
FLOW_UID_NAMESPACE = UUID("8d3f5a1c-6b2e-4f7a-9c41-2e7b5d9a0c63")

EXPORT_PROTOCOLS = {
    "NETFLOW_V5": "netflow_v5",
    "NETFLOW_V9": "netflow_v9",
    "IPFIX": "ipfix",
    "SFLOW_5": "sflow_v5",
}
# What an exporter's sequence number counts.
SEQUENCE_UNITS = {
    "netflow_v5": "records",
    "netflow_v9": "packets",
    "ipfix": "records",
    "sflow_v5": "datagrams",
}
PORT_PROTOCOLS = frozenset({6, 17, 33, 132})  # TCP, UDP, DCCP, SCTP
ICMP_PROTOCOLS = frozenset({1, 58})
FLOW_DIRECTIONS = {0: "ingress", 1: "egress"}
BIFLOW_DIRECTIONS = {0: "arbitrary", 1: "initiator", 2: "reverse_initiator", 3: "perimeter"}
FLOW_END_REASONS = {
    1: "idle_timeout",
    2: "active_timeout",
    3: "end_of_flow",
    4: "forced_end",
    5: "lack_of_resources",
}
_PROTOCOL_NAMES = {"TCP": 6, "UDP": 17, "ICMP": 1, "IPV6-ICMP": 58, "SCTP": 132, "GRE": 47}


class InvalidFlowRecord(ValueError):
    """A record that cannot become an event. ``reason`` is a short counter name."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class FlowRecord:
    """One GoFlow2 output record and the export-level facts every check needs."""

    raw: Mapping[str, Any]
    export_protocol: str
    exporter_address: str
    observation_domain_id: int
    sequence: int
    received_ns: int

    @property
    def sequence_unit(self) -> str:
        return SEQUENCE_UNITS[self.export_protocol]


@dataclass(frozen=True)
class ExporterInfo:
    """What the normalizer needs to know about the exporting device (from the config)."""

    id: str
    type: str
    site: str = ""
    sampling_interval: int | None = None
    synthetic: bool = False


def _uint(raw: Mapping[str, Any], key: str) -> int | None:
    value = raw.get(key)
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    number = int(value)
    return number if number >= 0 else None


def parse_line(line: str | bytes) -> FlowRecord:
    """Parse one GoFlow2 JSON line. Raises InvalidFlowRecord."""
    try:
        raw = json.loads(line)
    except (ValueError, UnicodeDecodeError):
        raise InvalidFlowRecord("unparseable", "not a JSON object") from None
    if not isinstance(raw, dict):
        raise InvalidFlowRecord("unparseable", "not a JSON object")
    protocol = EXPORT_PROTOCOLS.get(str(raw.get("type", "")))
    if protocol is None:
        raise InvalidFlowRecord("unsupported_type", f"unsupported record type {raw.get('type')!r}")
    try:
        exporter = str(ipaddress.ip_address(str(raw.get("sampler_address", ""))))
    except ValueError:
        raise InvalidFlowRecord("missing_exporter_address", "no valid sampler_address") from None
    received = _uint(raw, "time_received_ns")
    if not received:
        raise InvalidFlowRecord("missing_receive_time", "no time_received_ns")
    return FlowRecord(
        raw=raw,
        export_protocol=protocol,
        exporter_address=exporter,
        observation_domain_id=_uint(raw, "observation_domain_id") or 0,
        sequence=_uint(raw, "sequence_num") or 0,
        received_ns=received,
    )


def iso_utc_ns(timestamp_ns: int) -> str:
    seconds, nanoseconds = divmod(timestamp_ns, 1_000_000_000)
    moment = datetime.fromtimestamp(seconds, UTC).replace(microsecond=nanoseconds // 1000)
    return moment.isoformat().replace("+00:00", "Z")


def _address(raw: Mapping[str, Any], key: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        return ipaddress.ip_address(str(raw.get(key, "")))
    except ValueError:
        raise InvalidFlowRecord(
            "missing_addresses", "the record has no valid source/destination address"
        ) from None


def _protocol(raw: Mapping[str, Any]) -> int:
    value = raw.get("proto")
    if isinstance(value, str):  # GoFlow2 run without "render: proto: none"
        value = _PROTOCOL_NAMES.get(value.upper())
    number = _uint({"p": value}, "p")
    if number is None or number > 255:
        raise InvalidFlowRecord("invalid_protocol", "the record has no valid IP protocol number")
    return number


def flow_times(record: FlowRecord) -> tuple[int | None, int | None]:
    """Flow start/end in ns since the epoch, only where the exporter reported them.

    GoFlow2 fills a missing start or end with the export time; the mapping file's custom fields
    show which time elements were really in the record.
    """
    raw = record.raw
    start = _uint(raw, "time_flow_start_ns")
    end = _uint(raw, "time_flow_end_ns")
    protocol = record.export_protocol
    if protocol == "netflow_v5":
        return start, end  # always part of a v5 record
    if protocol == "sflow_v5":
        return None, None  # packet samples, not flows with a duration

    def side(uptime_key: str, absolute_key: str, decoded: int | None) -> int | None:
        if protocol == "netflow_v9":
            if uptime_key in raw:  # FIRST/LAST_SWITCHED, converted by GoFlow2
                return decoded
            absolute = _uint(raw, absolute_key)  # flowStart/EndMilliseconds, not converted
            return absolute * 1_000_000 if absolute else None
        if absolute_key in raw:  # IPFIX absolute or delta times, converted by GoFlow2
            return decoded
        uptime = _uint(raw, uptime_key)
        init = _uint(raw, "system_init_time_ms")
        if uptime is not None and init:  # flowStart/EndSysUpTime + systemInitTimeMilliseconds
            return (init + uptime) * 1_000_000
        return None

    return (
        side("start_sysuptime_ms", "flow_start_abs", start),
        side("end_sysuptime_ms", "flow_end_abs", end),
    )


def _sampling(raw: Mapping[str, Any], exporter: ExporterInfo) -> tuple[int | None, str]:
    announced = _uint(raw, "sampling_rate")
    if announced:
        return announced, "exporter"
    per_record = _uint(raw, "record_sampling_interval")
    if per_record:
        return per_record, "exporter_record"
    if exporter.sampling_interval:
        return exporter.sampling_interval, "collector_config"
    return None, "not_reported"


def flow_uid(record: FlowRecord, exporter: ExporterInfo, metadata: Mapping[str, Any]) -> UUID:
    raw = record.raw
    identity = "|".join(
        str(part)
        for part in (
            "exporter-flow",
            exporter.id,
            record.export_protocol,
            record.observation_domain_id,
            record.sequence,
            raw.get("src_addr"),
            raw.get("src_port"),
            raw.get("dst_addr"),
            raw.get("dst_port"),
            raw.get("proto"),
            raw.get("time_flow_start_ns"),
            raw.get("time_flow_end_ns"),
            raw.get("packets"),
            raw.get("bytes"),
            raw.get("in_if"),
            raw.get("out_if"),
            metadata.get("reverse_bytes"),
            metadata.get("exporter_flow_id"),
        )
    )
    return uuid5(FLOW_UID_NAMESPACE, identity)


def normalize_flow(
    record: FlowRecord, exporter: ExporterInfo, *, max_future_skew_seconds: float = 300
) -> dict[str, Any]:
    """Build the JSON body for the gateway. Raises InvalidFlowRecord."""
    raw = record.raw
    src = _address(raw, "src_addr")
    dst = _address(raw, "dst_addr")
    if src.version != dst.version:
        raise InvalidFlowRecord("mixed_ip_versions", "source and destination IP versions differ")
    protocol = _protocol(raw)
    start_ns, end_ns = flow_times(record)
    sampling_interval, sampling_source = _sampling(raw, exporter)

    metadata: dict[str, Any] = {
        "flow_source": FLOW_SOURCE,
        "flow_note": FLOW_NOTE,
        "exporter_id": exporter.id,
        "exporter_address": record.exporter_address,
        "exporter_type": exporter.type,
    }
    if exporter.site:
        metadata["exporter_site"] = exporter.site
    if exporter.synthetic:
        metadata["synthetic_test_data"] = True
    metadata |= {
        "export_protocol": record.export_protocol,
        "export_sequence": record.sequence,
        "sequence_unit": record.sequence_unit,
        "observation_time": iso_utc_ns(record.received_ns),
        "ip_version": src.version,
        "protocol_number": protocol,
        "transport": TRANSPORT_NAMES.get(protocol, "other"),
        "packets": _uint(raw, "packets") or 0,
        "bytes": _uint(raw, "bytes") or 0,
        "sampling_source": sampling_source,
        "counts_are_sampled": None if sampling_interval is None else sampling_interval > 1,
        "flow_times_reported": start_ns is not None or end_ns is not None,
    }
    if record.export_protocol != "netflow_v5":
        metadata["observation_domain_id"] = record.observation_domain_id
    if sampling_interval is not None:
        metadata["sampling_interval"] = sampling_interval
    if start_ns is not None:
        metadata["flow_start"] = iso_utc_ns(start_ns)
    if end_ns is not None:
        metadata["flow_end"] = iso_utc_ns(end_ns)
    if start_ns is not None and end_ns is not None:
        if start_ns <= end_ns:
            metadata["duration_seconds"] = round((end_ns - start_ns) / 1e9, 3)
        else:
            metadata["flow_times_inconsistent"] = True

    if protocol in PORT_PROTOCOLS:
        metadata["source_port"] = _uint(raw, "src_port") or 0
        metadata["destination_port"] = _uint(raw, "dst_port") or 0
    if protocol in ICMP_PROTOCOLS:
        icmp_type, icmp_code = _uint(raw, "icmp_type") or 0, _uint(raw, "icmp_code") or 0
        if icmp_type or icmp_code:
            metadata["icmp_type"], metadata["icmp_code"] = icmp_type, icmp_code
    if protocol == 6 and (flags := _uint(raw, "tcp_flags")):
        metadata["tcp_flags"] = [
            name for bit, name in enumerate(TCP_FLAG_NAMES) if flags >> bit & 1
        ]
        metadata["tcp_flags_value"] = flags

    for key, name in (("in_if", "ingress_interface"), ("out_if", "egress_interface")):
        if value := _uint(raw, key):
            metadata[name] = value
    vlan = _uint(raw, "src_vlan") or _uint(raw, "vlan_id")
    if vlan:
        metadata["vlan_id"] = vlan
    if post_vlan := _uint(raw, "dst_vlan"):
        metadata["post_vlan_id"] = post_vlan
    if dot1q := _uint(raw, "dot1q_vlan_id"):
        metadata["dot1q_vlan_id"] = dot1q
    if (direction := _uint(raw, "flow_direction")) is not None and direction in FLOW_DIRECTIONS:
        metadata["flow_direction"] = FLOW_DIRECTIONS[direction]
    if (reason := _uint(raw, "flow_end_reason")) in FLOW_END_REASONS:
        metadata["flow_end_reason"] = FLOW_END_REASONS[reason]
    if (flow_id := _uint(raw, "exporter_flow_id")) is not None:
        metadata["exporter_flow_id"] = flow_id

    bidirectional = False
    for key in (
        "reverse_packets", "reverse_bytes", "initiator_packets", "initiator_bytes",
        "responder_packets", "responder_bytes", "packet_total_count", "octet_total_count",
    ):  # fmt: skip
        if (value := _uint(raw, key)) is not None:
            metadata[key] = value
            bidirectional |= not key.endswith("_total_count")
    metadata["direction_model"] = "bidirectional" if bidirectional else "unidirectional"
    if (biflow := _uint(raw, "biflow_direction")) in BIFLOW_DIRECTIONS:
        metadata["biflow_direction"] = BIFLOW_DIRECTIONS[biflow]

    timestamp_ns = end_ns or start_ns or record.received_ns
    ahead_seconds = (timestamp_ns - record.received_ns) / 1e9
    if ahead_seconds > max_future_skew_seconds:
        # The exporter's clock runs ahead; keep its times in metadata, date the event by arrival.
        metadata["exporter_clock_ahead_seconds"] = round(ahead_seconds, 3)
        timestamp_ns = record.received_ns

    return {
        "event_uid": str(flow_uid(record, exporter, metadata)),
        "timestamp": iso_utc_ns(timestamp_ns),
        "source": SOURCE,
        "hostname": exporter.id,
        "event_type": EVENT_TYPE,
        "category": EventCategory.NETWORK_FLOWS.value,
        "source_ip": str(src),
        "destination_ip": str(dst),
        "metadata": metadata,
    }
