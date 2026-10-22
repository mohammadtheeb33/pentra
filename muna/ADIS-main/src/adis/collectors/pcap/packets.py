"""Read packet header metadata from PCAP/PCAPNG files with Scapy, one packet at a time.

Scapy's dissection is limited to link, network and transport headers while a file is read,
so application payloads are never parsed: their bytes stay opaque and are only counted. Each
packet is dropped as soon as its metadata is extracted, so memory use does not grow with the
file size.
"""

import functools
import logging
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any

logger = logging.getLogger(__name__)

IPV4_ETHERTYPE = 0x0800
IPV6_ETHERTYPE = 0x86DD
# Address families used by the BSD/macOS/Windows loopback link type (DLT_NULL).
LOOPBACK_IP_FAMILIES = {2, 10, 23, 24, 28, 30}
TCP_PROTOCOL = 6
UDP_PROTOCOL = 17


class CaptureFileError(Exception):
    """The file does not exist or is not a PCAP/PCAPNG capture."""


@dataclass(frozen=True, slots=True)
class PacketMeta:
    """Header facts about one IP packet. No payload bytes are kept."""

    timestamp_ns: int
    ip_version: int
    src_ip: str
    dst_ip: str
    protocol: int
    src_port: int | None
    dst_port: int | None
    ip_length: int  # bytes of the IP packet as stated in its header (like NetFlow octets)
    wire_length: int  # bytes of the whole frame on the wire, from the capture record
    tcp_flags: int | None = None
    fragment: bool = False  # a later IP fragment: no transport header, so no ports


@dataclass
class ReadStats:
    capture_format: str = ""
    packets: int = 0
    ip_packets: int = 0
    non_ip: int = 0
    malformed: int = 0
    damaged: str | None = None  # why reading stopped before the end of the file, if it did


NON_IP = "non_ip"
MALFORMED = "malformed"


@functools.cache
def scapy_namespace() -> SimpleNamespace:
    """Import Scapy on first use (it is slow to import) without its start-up warnings."""
    for name in ("scapy.runtime", "scapy.loading"):
        logging.getLogger(name).setLevel(logging.ERROR)
    from scapy.config import conf
    from scapy.error import Scapy_Exception
    from scapy.layers import inet6
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.l2 import CookedLinux, CookedLinuxV2, Dot1Q, Ether, Loopback
    from scapy.packet import NoPayload, Raw
    from scapy.utils import PcapNgReader, PcapReader

    ipv6_extensions = tuple(
        getattr(inet6, name)
        for name in (
            "IPv6ExtHdrHopByHop",
            "IPv6ExtHdrRouting",
            "IPv6ExtHdrFragment",
            "IPv6ExtHdrDestOpt",
            "IPv6ExtHdrSegmentRouting",
        )
    )
    link_layers = (Ether, Dot1Q, CookedLinux, CookedLinuxV2, Loopback)
    return SimpleNamespace(
        conf=conf,
        Scapy_Exception=Scapy_Exception,
        IP=IP,
        IPv6=inet6.IPv6,
        IPv6ExtHdrFragment=inet6.IPv6ExtHdrFragment,
        ipv6_extensions=ipv6_extensions,
        TCP=TCP,
        UDP=UDP,
        Ether=Ether,
        Dot1Q=Dot1Q,
        CookedLinux=CookedLinux,
        CookedLinuxV2=CookedLinuxV2,
        Loopback=Loopback,
        NoPayload=NoPayload,
        Raw=Raw,
        PcapReader=PcapReader,
        PcapNgReader=PcapNgReader,
        header_layers=[*link_layers, IP, inet6.IPv6, *ipv6_extensions, TCP, UDP],
    )


@contextmanager
def header_only_dissection() -> Iterator[None]:
    """Make Scapy decode only the header layers; everything above them stays raw bytes."""
    s = scapy_namespace()
    s.conf.layers.filter(s.header_layers)
    try:
        yield
    finally:
        s.conf.layers.unfilter()


def read_packets(
    path: Path, stats: ReadStats, *, max_packets: int | None = None
) -> Iterator[PacketMeta]:
    """Yield metadata of every IP packet in ``path``, updating ``stats`` as it goes.

    Non-IP frames (ARP, LLDP...) and malformed packets are counted and skipped. If the file
    itself is damaged part-way, reading stops there and ``stats.damaged`` says why.
    """
    s = scapy_namespace()
    if not path.is_file():
        raise CaptureFileError(f"{path} does not exist or is not a file")
    try:
        reader = s.PcapReader(str(path))
    except (s.Scapy_Exception, OSError, ValueError, EOFError) as exc:
        raise CaptureFileError(f"{path.name} is not a PCAP or PCAPNG file ({exc})") from None
    stats.capture_format = "pcapng" if isinstance(reader, s.PcapNgReader) else "pcap"

    with reader, header_only_dissection():
        while max_packets is None or stats.packets < max_packets:
            try:
                packet = reader.read_packet()
            except EOFError:
                break
            except Exception as exc:  # a damaged record: keep what was read so far
                stats.damaged = f"reading stopped after packet {stats.packets}: {exc}"
                logger.warning("%s: %s", path.name, stats.damaged)
                break
            if packet is None:
                break
            stats.packets += 1
            meta = packet_metadata(packet)
            if meta == NON_IP:
                stats.non_ip += 1
            elif meta == MALFORMED:
                stats.malformed += 1
            else:
                stats.ip_packets += 1
                yield meta


def packet_metadata(packet: Any) -> PacketMeta | str:
    """Header metadata of a dissected Scapy packet, or NON_IP / MALFORMED.

    Used for packets read from files and for packets captured live.
    """
    s = scapy_namespace()
    if isinstance(packet, s.Raw):
        return MALFORMED  # the link layer itself could not be decoded
    timestamp_ns = int(packet.time * 1_000_000_000)
    wire_length = int(getattr(packet, "wirelen", None) or len(packet))
    if s.IP in packet:
        return _ipv4(packet[s.IP], timestamp_ns, wire_length, s)
    if s.IPv6 in packet:
        return _ipv6(packet[s.IPv6], timestamp_ns, wire_length, s)
    return MALFORMED if _link_announces_ip(packet, s) else NON_IP


def _ipv4(ip: Any, timestamp_ns: int, wire_length: int, s: SimpleNamespace) -> PacketMeta | str:
    if ip.version != 4 or ip.ihl is None or ip.ihl < 5:
        return MALFORMED
    if ip.len and ip.len < ip.ihl * 4:
        return MALFORMED
    fragmented = bool(ip.frag) or bool(int(ip.flags) & 0x1)  # offset > 0 or "more fragments"
    later_fragment = ip.frag > 0
    transport = (None, None, None) if later_fragment else _transport(ip.payload, ip.proto, s)
    if transport == MALFORMED:
        if not fragmented:
            return MALFORMED
        transport = (None, None, None)
    src_port, dst_port, flags = transport
    return PacketMeta(
        timestamp_ns=timestamp_ns,
        ip_version=4,
        src_ip=ip.src,
        dst_ip=ip.dst,
        protocol=ip.proto,
        src_port=src_port,
        dst_port=dst_port,
        ip_length=ip.len or len(ip),
        wire_length=wire_length,
        tcp_flags=flags,
        fragment=later_fragment,
    )


def _ipv6(ip6: Any, timestamp_ns: int, wire_length: int, s: SimpleNamespace) -> PacketMeta | str:
    if ip6.version != 6:
        return MALFORMED
    protocol = ip6.nh
    layer = ip6.payload
    later_fragment = False
    while isinstance(layer, s.ipv6_extensions):
        if isinstance(layer, s.IPv6ExtHdrFragment) and layer.offset:
            later_fragment = True
        protocol = layer.nh
        layer = layer.payload
    transport = (None, None, None) if later_fragment else _transport(layer, protocol, s)
    if transport == MALFORMED:
        return MALFORMED
    src_port, dst_port, flags = transport
    return PacketMeta(
        timestamp_ns=timestamp_ns,
        ip_version=6,
        src_ip=ip6.src,
        dst_ip=ip6.dst,
        protocol=protocol,
        src_port=src_port,
        dst_port=dst_port,
        ip_length=40 + (ip6.plen or 0),
        wire_length=wire_length,
        tcp_flags=flags,
        fragment=later_fragment,
    )


def _transport(layer: Any, protocol: int, s: SimpleNamespace) -> tuple[Any, Any, Any] | str:
    """(source port, destination port, TCP flags) from the transport header, if any."""
    if protocol == TCP_PROTOCOL:
        if not isinstance(layer, s.TCP) or (layer.dataofs is not None and layer.dataofs < 5):
            return MALFORMED
        return layer.sport, layer.dport, int(layer.flags)
    if protocol == UDP_PROTOCOL:
        if not isinstance(layer, s.UDP):
            return MALFORMED
        return layer.sport, layer.dport, None
    return None, None, None  # ICMP, GRE, ESP...: no ports


def _link_announces_ip(packet: Any, s: SimpleNamespace) -> bool:
    """True if the link-layer header says IP follows (so a missing IP header means damage)."""
    ether_type = None
    layer = packet
    while not isinstance(layer, s.NoPayload):
        if isinstance(layer, s.Loopback):
            return layer.type in LOOPBACK_IP_FAMILIES
        if isinstance(layer, (s.Ether, s.Dot1Q)):
            ether_type = layer.type
        elif isinstance(layer, (s.CookedLinux, s.CookedLinuxV2)):
            ether_type = layer.proto
        layer = layer.payload
    return ether_type in (IPV4_ETHERTYPE, IPV6_ETHERTYPE)
