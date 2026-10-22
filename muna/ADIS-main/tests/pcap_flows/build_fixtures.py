"""Build the small, safe capture files used by the PCAP tests.

The packets are constructed in memory and written straight to files; nothing is sent on any
network. Addresses come from the documentation ranges (RFC 5737, RFC 3849), MAC addresses are
locally administered, and every payload is zero bytes. Running this again reproduces the
committed files byte for byte:

    .\\.venv\\Scripts\\python.exe tests\\pcap_flows\\build_fixtures.py
"""

import logging
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

for _name in ("scapy.runtime", "scapy.loading"):
    logging.getLogger(_name).setLevel(logging.ERROR)

from scapy.layers.inet import ICMP, IP, TCP, UDP  # noqa: E402
from scapy.layers.inet6 import IPv6, IPv6ExtHdrHopByHop  # noqa: E402
from scapy.layers.l2 import ARP, Dot1Q, Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402
from scapy.utils import wrpcap, wrpcapng  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
T0 = Decimal(int(datetime(2026, 10, 1, 10, 0, tzinfo=UTC).timestamp()))

HOST_A, HOST_B, HOST_C = "192.0.2.10", "198.51.100.20", "203.0.113.53"
V6_A, V6_B, V6_C = "2001:db8::10", "2001:db8::20", "2001:db8::30"
MAC_A, MAC_B = "02:00:00:00:00:0a", "02:00:00:00:00:0b"


def _eth(forward: bool = True) -> Ether:
    return Ether(src=MAC_A, dst=MAC_B) if forward else Ether(src=MAC_B, dst=MAC_A)


def _zeros(size: int) -> Raw:
    return Raw(b"\x00" * size)


def build_packets() -> list:
    """(time offset in seconds, packet) for every packet, in capture order."""
    tcp_ab = {"sport": 51000, "dport": 443}
    tcp_ba = {"sport": 443, "dport": 51000}
    timeline = [
        # IPv4 TCP session A:51000 <-> B:443 (two directional flows)
        ("0.000", _eth() / IP(src=HOST_A, dst=HOST_B) / TCP(**tcp_ab, flags="S")),
        ("0.010", _eth(False) / IP(src=HOST_B, dst=HOST_A) / TCP(**tcp_ba, flags="SA")),
        ("0.011", _eth() / IP(src=HOST_A, dst=HOST_B) / TCP(**tcp_ab, flags="A")),
        ("0.020", _eth() / IP(src=HOST_A, dst=HOST_B) / TCP(**tcp_ab, flags="PA") / _zeros(100)),
        (
            "0.050",
            _eth(False) / IP(src=HOST_B, dst=HOST_A) / TCP(**tcp_ba, flags="PA") / _zeros(500),
        ),
        ("0.051", _eth() / IP(src=HOST_A, dst=HOST_B) / TCP(**tcp_ab, flags="A")),
        ("0.060", _eth() / IP(src=HOST_A, dst=HOST_B) / TCP(**tcp_ab, flags="FA")),
        ("0.070", _eth(False) / IP(src=HOST_B, dst=HOST_A) / TCP(**tcp_ba, flags="FA")),
        ("0.071", _eth() / IP(src=HOST_A, dst=HOST_B) / TCP(**tcp_ab, flags="A")),
        # IPv4 UDP A:53000 -> C:53 and the reply
        ("1.000", _eth() / IP(src=HOST_A, dst=HOST_C) / UDP(sport=53000, dport=53) / _zeros(30)),
        (
            "1.010",
            _eth(False) / IP(src=HOST_C, dst=HOST_A) / UDP(sport=53, dport=53000) / _zeros(60),
        ),
        ("1.500", _eth() / IP(src=HOST_A, dst=HOST_C) / UDP(sport=53000, dport=53) / _zeros(30)),
        # IPv6 TCP connection attempt answered by a reset
        ("2.000", _eth() / IPv6(src=V6_A, dst=V6_B) / TCP(sport=50000, dport=80, flags="S")),
        ("2.001", _eth(False) / IPv6(src=V6_B, dst=V6_A) / TCP(sport=80, dport=50000, flags="RA")),
        # IPv6 UDP behind a Hop-by-Hop extension header
        (
            "3.000",
            _eth()
            / IPv6(src=V6_A, dst=V6_C)
            / IPv6ExtHdrHopByHop()
            / UDP(sport=5353, dport=5353)
            / _zeros(20),
        ),
        # ICMP echo request and reply (no ports)
        ("4.000", _eth() / IP(src=HOST_A, dst=HOST_B) / ICMP(type=8) / _zeros(32)),
        ("4.001", _eth(False) / IP(src=HOST_B, dst=HOST_A) / ICMP(type=0) / _zeros(32)),
        # GRE: a protocol without ports
        ("5.000", _eth() / IP(src=HOST_A, dst="198.51.100.99", proto=47) / _zeros(24)),
        # VLAN-tagged UDP
        (
            "6.000",
            _eth()
            / Dot1Q(vlan=10)
            / IP(src="192.0.2.30", dst="192.0.2.40")
            / UDP(sport=40000, dport=9999)
            / _zeros(10),
        ),
        # A later IPv4 fragment: no transport header, so no ports
        ("7.000", _eth() / IP(src=HOST_A, dst=HOST_B, proto=17, frag=185) / _zeros(100)),
        # Not IP: ARP request
        (
            "8.000",
            Ether(src=MAC_A, dst="ff:ff:ff:ff:ff:ff")
            / ARP(hwsrc=MAC_A, psrc=HOST_A, hwdst="00:00:00:00:00:00", pdst="192.0.2.1"),
        ),
        # Malformed: IPv4 announced, but only 10 bytes of IP header
        ("9.000", Ether(src=MAC_A, dst=MAC_B, type=0x0800) / Raw(b"\x45" + b"\x00" * 9)),
        # Malformed: TCP announced, but only 8 bytes of TCP header
        ("10.000", _eth() / IP(src=HOST_A, dst=HOST_B, proto=6) / _zeros(8)),
        # The A:53000 -> C:53 5-tuple again, long after the idle timeout: a new flow
        ("100.000", _eth() / IP(src=HOST_A, dst=HOST_C) / UDP(sport=53000, dport=53) / _zeros(30)),
    ]
    packets = []
    for offset, packet in timeline:
        packet.time = T0 + Decimal(offset)
        packets.append(packet)
    return packets


def write_fixtures(directory: Path = FIXTURES) -> tuple[Path, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    packets = build_packets()
    pcap, pcapng = directory / "lab_sample.pcap", directory / "lab_sample.pcapng"
    wrpcap(str(pcap), packets)
    wrpcapng(str(pcapng), packets)
    return pcap, pcapng


if __name__ == "__main__":
    for written in write_fixtures():
        print(f"wrote {written} ({written.stat().st_size} bytes)")
