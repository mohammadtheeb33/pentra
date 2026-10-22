"""Encoders for SYNTHETIC NetFlow v5, NetFlow v9 and IPFIX export packets.

They exist only to build clearly labelled test traffic for the ADIS flow collector
(``adis-flow-simulate`` and the tests). Decoding real exports is GoFlow2's job; nothing here is
used to read network traffic. Formats: NetFlow v5 (Cisco), NetFlow v9 (RFC 3954), IPFIX
(RFC 7011; reverse elements from RFC 5103 use enterprise number 29305).
"""

import ipaddress
import struct
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

REVERSE_PEN = 29305  # RFC 5103 reverse information elements


@dataclass(frozen=True)
class FieldSpec:
    """One template field: information element number, length in bytes, enterprise number."""

    ie: int
    length: int
    enterprise: int | None = None


def encode_value(value: Any, length: int) -> bytes:
    """Big-endian encoding of an integer, an IP address (string or object) or raw bytes."""
    if isinstance(value, bytes):
        if len(value) != length:
            raise ValueError(f"expected {length} bytes, got {len(value)}")
        return value
    if isinstance(value, str):
        value = ipaddress.ip_address(value)
    if isinstance(value, ipaddress.IPv4Address | ipaddress.IPv6Address):
        packed = value.packed
        if len(packed) != length:
            raise ValueError(f"address {value} does not fit {length} bytes")
        return packed
    return int(value).to_bytes(length, "big")


def _padded(data: bytes) -> bytes:
    return data + b"\x00" * (-len(data) % 4)


# --- NetFlow v5 -------------------------------------------------------------------------------

V5_MAX_RECORDS = 30
_V5_HEADER = struct.Struct("!HHIIIIBBH")
_V5_RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")


@dataclass(frozen=True)
class V5Record:
    src: str
    dst: str
    protocol: int
    packets: int
    octets: int
    first_ms: int  # router uptime (ms) when the flow started
    last_ms: int
    src_port: int = 0
    dst_port: int = 0
    tcp_flags: int = 0
    input_if: int = 0
    output_if: int = 0
    next_hop: str = "0.0.0.0"
    tos: int = 0
    src_as: int = 0
    dst_as: int = 0
    src_mask: int = 0
    dst_mask: int = 0


def netflow_v5(
    records: Sequence[V5Record],
    *,
    sys_uptime_ms: int,
    unix_secs: int,
    unix_nsecs: int = 0,
    flow_sequence: int,
    engine_type: int = 0,
    engine_id: int = 0,
    sampling_interval: int = 0,
    sampling_mode: int = 0,
) -> bytes:
    if not 1 <= len(records) <= V5_MAX_RECORDS:
        raise ValueError("a NetFlow v5 packet carries 1 to 30 records")
    sampling = (sampling_mode & 0x3) << 14 | (sampling_interval & 0x3FFF)
    header = _V5_HEADER.pack(
        5,
        len(records),
        sys_uptime_ms & 0xFFFFFFFF,
        unix_secs,
        unix_nsecs,
        flow_sequence & 0xFFFFFFFF,
        engine_type,
        engine_id,
        sampling,
    )
    body = b"".join(
        _V5_RECORD.pack(
            ipaddress.IPv4Address(r.src).packed,
            ipaddress.IPv4Address(r.dst).packed,
            ipaddress.IPv4Address(r.next_hop).packed,
            r.input_if,
            r.output_if,
            r.packets,
            r.octets,
            r.first_ms & 0xFFFFFFFF,
            r.last_ms & 0xFFFFFFFF,
            r.src_port,
            r.dst_port,
            0,
            r.tcp_flags,
            r.protocol,
            r.tos,
            r.src_as,
            r.dst_as,
            r.src_mask,
            r.dst_mask,
            0,
        )
        for r in records
    )
    return header + body


# --- Template-based formats (NetFlow v9 and IPFIX) ----------------------------------------------


def data_set(set_id: int, fields: Sequence[FieldSpec], records: Sequence[Sequence[Any]]) -> bytes:
    """A NetFlow v9 data FlowSet / IPFIX data set (same layout), padded to 4 bytes."""
    if set_id < 256:
        raise ValueError("data sets use template ids 256 and above")
    body = b""
    for record in records:
        if len(record) != len(fields):
            raise ValueError("record does not match its template")
        body += b"".join(encode_value(v, f.length) for v, f in zip(record, fields, strict=True))
    return _padded_set(set_id, body)


def _v9_field(spec: FieldSpec) -> bytes:
    if spec.enterprise is not None:
        raise ValueError("NetFlow v9 has no enterprise-specific fields")
    return struct.pack("!HH", spec.ie, spec.length)


def v9_template_flowset(templates: Mapping[int, Sequence[FieldSpec]]) -> bytes:
    body = b"".join(
        struct.pack("!HH", template_id, len(fields)) + b"".join(_v9_field(f) for f in fields)
        for template_id, fields in templates.items()
    )
    return struct.pack("!HH", 0, 4 + len(body)) + body


def v9_options_template_flowset(
    template_id: int, scope: Sequence[FieldSpec], options: Sequence[FieldSpec]
) -> bytes:
    scope_bytes = b"".join(_v9_field(f) for f in scope)
    option_bytes = b"".join(_v9_field(f) for f in options)
    body = struct.pack("!HHH", template_id, len(scope_bytes), len(option_bytes))
    return _padded_set(1, body + scope_bytes + option_bytes)


def netflow_v9(
    flowsets: Sequence[bytes],
    *,
    record_count: int,
    sys_uptime_ms: int,
    unix_secs: int,
    sequence: int,
    source_id: int,
) -> bytes:
    """``record_count`` = template, options template and data records in the packet."""
    header = struct.pack(
        "!HHIIII",
        9,
        record_count,
        sys_uptime_ms & 0xFFFFFFFF,
        unix_secs,
        sequence & 0xFFFFFFFF,
        source_id,
    )
    return header + b"".join(flowsets)


def _ipfix_field(spec: FieldSpec) -> bytes:
    if spec.enterprise is None:
        return struct.pack("!HH", spec.ie, spec.length)
    return struct.pack("!HHI", spec.ie | 0x8000, spec.length, spec.enterprise)


def ipfix_template_set(templates: Mapping[int, Sequence[FieldSpec]]) -> bytes:
    """Template set (id 2). An empty field list withdraws that template (RFC 7011 8.1)."""
    body = b"".join(
        struct.pack("!HH", template_id, len(fields)) + b"".join(_ipfix_field(f) for f in fields)
        for template_id, fields in templates.items()
    )
    return struct.pack("!HH", 2, 4 + len(body)) + body


def ipfix_options_template_set(
    template_id: int, scope: Sequence[FieldSpec], options: Sequence[FieldSpec]
) -> bytes:
    fields = [*scope, *options]
    body = struct.pack("!HHH", template_id, len(fields), len(scope))
    body += b"".join(_ipfix_field(f) for f in fields)
    return _padded_set(3, body)


def ipfix_message(
    sets: Sequence[bytes], *, export_time: int, sequence: int, domain_id: int
) -> bytes:
    """``sequence`` = number of data records sent before this message (RFC 7011 3.1)."""
    body = b"".join(sets)
    header = struct.pack(
        "!HHIII", 10, 16 + len(body), export_time, sequence & 0xFFFFFFFF, domain_id
    )
    return header + body


def _padded_set(set_id: int, body: bytes) -> bytes:
    padded = _padded(body)
    return struct.pack("!HH", set_id, 4 + len(padded)) + padded
