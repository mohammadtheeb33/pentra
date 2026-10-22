"""Turn a flow built from captured packets into an ADIS SecurityEvent (category network_flows).

These records are built by ADIS from packet headers, either read from a capture file
(``"source": "pcap"``) or captured live on an interface (``"source": "live_capture"``). Both
carry ``"event_type": "pcap_flow"`` and ``metadata.flow_source = "pcap_derived"`` so they are
never confused with records exported by a NetFlow/IPFIX device, which a future collector would
mark with ``"flow_source": "exporter"``.
"""

import ipaddress
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid5

from adis.collectors.pcap.flows import TCP_FLAG_NAMES, Flow
from adis.common.schema import EventCategory

SOURCE = "pcap"
LIVE_SOURCE = "live_capture"
EVENT_TYPE = "pcap_flow"
FLOW_SOURCE = "pcap_derived"
FLOW_NOTE = (
    "Flow aggregated by ADIS from captured packet headers (a capture file or a live "
    "interface). It is not a record from a NetFlow/IPFIX exporter."
)
# Fixed namespace: the same flow from the same capture point always gets the same event_uid,
# so re-processing a file produces recognisable duplicates instead of new events.
FLOW_UID_NAMESPACE = UUID("4b6f2d9e-1c3a-4e8b-9f70-5d2a6c8e1b34")
TRANSPORT_NAMES = {
    1: "icmp",
    2: "igmp",
    6: "tcp",
    17: "udp",
    47: "gre",
    50: "esp",
    51: "ah",
    58: "icmpv6",
    132: "sctp",
}


def iso_utc(timestamp_ns: int) -> str:
    seconds, nanoseconds = divmod(timestamp_ns, 1_000_000_000)
    moment = datetime.fromtimestamp(seconds, UTC).replace(microsecond=nanoseconds // 1000)
    return moment.isoformat().replace("+00:00", "Z")


def flow_uid(flow: Flow, sensor: str) -> UUID:
    key = flow.key
    identity = (
        f"pcap-flow|{sensor.lower()}|{key.ip_version}|{key.protocol}|{key.src_ip}|"
        f"{key.src_port}|{key.dst_ip}|{key.dst_port}|{flow.first_seen_ns}"
    )
    return uuid5(FLOW_UID_NAMESPACE, identity)


def flow_in_networks(flow: Flow, networks: Sequence[Any]) -> bool:
    """True if the flow's source or destination address is in one of ``networks``."""
    addresses = (ipaddress.ip_address(flow.key.src_ip), ipaddress.ip_address(flow.key.dst_ip))
    return any(address in network for address in addresses for network in networks)


def flow_payload(
    flow: Flow,
    *,
    sensor: str,
    capture: Mapping[str, Any],
    idle_timeout: float,
    active_timeout: float,
    source: str = SOURCE,
) -> dict[str, Any]:
    """Build the JSON body for POST /api/security-event. Only header metadata is included.

    ``capture`` describes where the packets came from (capture_mode, capture_file or
    capture_interface, ...); it is copied into the metadata.
    """
    key = flow.key
    metadata: dict[str, Any] = {
        "flow_source": FLOW_SOURCE,
        "flow_note": FLOW_NOTE,
        **capture,
        "ip_version": key.ip_version,
        "protocol_number": key.protocol,
        "transport": TRANSPORT_NAMES.get(key.protocol, "other"),
        "first_seen": iso_utc(flow.first_seen_ns),
        "last_seen": iso_utc(flow.last_seen_ns),
        "duration_seconds": round(flow.duration_ns / 1_000_000_000, 6),
        "packets": flow.packets,
        "bytes": flow.bytes,
        "frame_bytes": flow.frame_bytes,
        "end_reason": flow.end_reason,
        "idle_timeout_seconds": idle_timeout,
        "active_timeout_seconds": active_timeout,
    }
    if key.src_port is not None:
        metadata["source_port"] = key.src_port
    if key.dst_port is not None:
        metadata["destination_port"] = key.dst_port
    if flow.fragments:
        metadata["fragments_without_ports"] = flow.fragments
    if key.protocol == 6:
        metadata["tcp_flags"] = flow.tcp_flag_names
        metadata["tcp_flag_counts"] = {
            name: count
            for name, count in zip(TCP_FLAG_NAMES, flow.tcp_flag_counts, strict=True)
            if count
        }
    return {
        "event_uid": str(flow_uid(flow, sensor)),
        "timestamp": iso_utc(flow.first_seen_ns),
        "source": source,
        "hostname": sensor,
        "event_type": EVENT_TYPE,
        "category": EventCategory.NETWORK_FLOWS.value,
        "source_ip": key.src_ip,
        "destination_ip": key.dst_ip,
        "metadata": metadata,
    }
