"""Capture source (fed with fixture packets), interface selection and the capture filter."""

from pathlib import Path

import pytest

from adis.collectors.livecapture.interfaces import (
    InterfaceInfo,
    InterfaceSelectionError,
    capture_available,
    list_interfaces,
    resolve_interface,
)
from adis.collectors.livecapture.source import (
    CaptureUnavailable,
    ScapyLiveSource,
    build_capture_filter,
    local_address_set,
)
from adis.collectors.pcap.packets import header_only_dissection

FIXTURES = Path(__file__).resolve().parents[1] / "pcap_flows" / "fixtures"
LAB =InterfaceInfo(9, "Ethernet 2", "VirtualBox Host-Only Ethernet Adapter", ("192.0.2.10",))
INTERFACES = [
    InterfaceInfo(1, "Loopback Pseudo-Interface 1", "Software Loopback Interface 1",
                  ("127.0.0.1", "::1")),
    InterfaceInfo(7, "Wi-Fi 3", "Realtek 802.11ac Adapter", ("192.0.2.77", "2001:db8::77")),
    LAB,
    InterfaceInfo(12, "Local Area Connection* 7", "WAN Miniport (PPPOE)", ()),
    InterfaceInfo(13, "Local Area Connection* 8", "WAN Miniport (PPPOE)", ()),
]


def fixture_packets():
    from scapy.utils import rdpcap

    with header_only_dissection():
        return list(rdpcap(str(FIXTURES / "lab_sample.pcap")))


def source(local_addresses, queue_size=100):
    return ScapyLiveSource(
        LAB,
        promiscuous=False,
        snaplen=160,
        capture_filter="",
        local_addresses=local_addresses,
        queue_size=queue_size,
    )


def test_only_this_computers_traffic_is_kept():
    live = source(local_address_set(LAB))

    for packet in fixture_packets():
        live.handle_packet(packet)

    stats = live.stats
    assert (stats.captured, stats.non_ip, stats.malformed) == (24, 1, 2)
    assert stats.not_local == 4  # the VLAN host pair and the three IPv6 packets
    assert stats.ip_packets == 17
    first = live.get(timeout=0)
    assert (first.src_ip, first.dst_port, first.tcp_flags) == ("192.0.2.10", 443, 0x02)


def test_without_a_local_restriction_every_ip_packet_is_kept():
    live = source(None)

    for packet in fixture_packets():
        live.handle_packet(packet)

    assert (live.stats.ip_packets, live.stats.not_local) == (21, 0)


def test_a_full_queue_counts_drops_instead_of_growing():
    live = source(None, queue_size=5)

    for packet in fixture_packets():
        live.handle_packet(packet)

    assert (live.stats.ip_packets, live.stats.queue_drops) == (5, 16)


def test_start_refuses_without_npcap():
    available, reason = capture_available()
    if available:
        pytest.skip("Npcap is installed here")

    with pytest.raises(CaptureUnavailable, match="Npcap"):
        source(None).start()
    assert "does not install" in reason


@pytest.mark.parametrize(
    ("selector", "index"),
    [("Ethernet 2", 9), ("ethernet 2", 9), ("#9", 9), ("9", 9), ("Wi-Fi 3", 7),
     ("VirtualBox Host-Only Ethernet Adapter", 9)],
)
def test_interfaces_are_selected_explicitly(selector, index):
    assert resolve_interface(selector, INTERFACES).index == index


@pytest.mark.parametrize("selector", ["Ethernet", "Wi-Fi", "eth0", ""])
def test_partial_or_unknown_names_are_refused(selector):
    with pytest.raises(InterfaceSelectionError, match="--list-interfaces"):
        resolve_interface(selector, INTERFACES)


def test_ambiguous_descriptions_are_refused():
    with pytest.raises(InterfaceSelectionError, match="several"):
        resolve_interface("WAN Miniport (PPPOE)", INTERFACES)


def test_loopback_detection():
    assert INTERFACES[0].is_loopback
    assert not LAB.is_loopback


def test_local_addresses_include_loopback():
    assert local_address_set(LAB) == {"192.0.2.10", "127.0.0.1", "::1"}


def test_this_computers_interfaces_can_be_listed():
    interfaces = list_interfaces()

    assert interfaces
    assert all(isinstance(info.index, int) and info.name for info in interfaces)
    assert all("%" not in address for info in interfaces for address in info.addresses)


def test_capture_filter_composition():
    bpf = build_capture_filter(
        local_addresses={"192.0.2.10", "::1"},
        networks=["192.0.2.0/24"],
        exclude_endpoints={("127.0.0.1", 8010)},
        exclude_tcp_ports=[9092],
        extra="tcp or udp",
    )

    assert bpf == (
        "(ip or ip6) and (host 192.0.2.10 or host ::1) and (net 192.0.2.0/24) and "
        "not (tcp port 8010 and host 127.0.0.1) and not tcp port 9092 and (tcp or udp)"
    )


def test_minimal_capture_filter_is_ip_only():
    assert build_capture_filter() == "(ip or ip6)"
