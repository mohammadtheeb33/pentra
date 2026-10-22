"""Flow aggregation, with hand-made packet metadata and with the fixture capture."""

from adis.collectors.pcap.flows import FlowAggregator
from adis.collectors.pcap.packets import PacketMeta, ReadStats, read_packets

from .conftest import EXPECTED_FLOWS, LATE_UDP_FLOW

SECOND = 1_000_000_000


def packet(t: float, src="192.0.2.1", dst="192.0.2.2", sport=1000, dport=80, flags=None, size=40):
    return PacketMeta(
        timestamp_ns=int(t * SECOND),
        ip_version=4,
        src_ip=src,
        dst_ip=dst,
        protocol=6 if flags is not None else 17,
        src_port=sport,
        dst_port=dport,
        ip_length=size,
        wire_length=size + 14,
        tcp_flags=flags,
    )


def aggregate(packets, idle=30.0, active=120.0, max_flows=1000):
    aggregator = FlowAggregator(idle_timeout=idle, active_timeout=active, max_flows=max_flows)
    ended = []
    for item in packets:
        ended += aggregator.add(item)
    return ended + aggregator.flush()


def key_tuple(flow):
    k = flow.key
    return (k.ip_version, k.src_ip, k.dst_ip, k.protocol, k.src_port, k.dst_port)


def summary(flow):
    return (flow.packets, flow.bytes, flow.frame_bytes, flow.duration_ns, flow.tcp_flag_names,
            flow.end_reason)


def test_fixture_capture_gives_the_expected_flows(capture):
    flows = aggregate(read_packets(capture, ReadStats()))

    late = [f for f in flows if f.end_reason == "end_of_capture"]
    earlier = [f for f in flows if f.end_reason != "end_of_capture"]
    assert {key_tuple(f): summary(f) for f in earlier} == EXPECTED_FLOWS
    assert [(key_tuple(f), summary(f)) for f in late] == [LATE_UDP_FLOW]


def test_directions_are_separate_flows():
    reply = packet(0.1, "192.0.2.2", "192.0.2.1", 80, 1000, 0x12)
    flows = aggregate([packet(0, flags=0x02), reply])

    assert {(f.key.src_ip, f.key.dst_ip) for f in flows} == {
        ("192.0.2.1", "192.0.2.2"),
        ("192.0.2.2", "192.0.2.1"),
    }


def test_counts_bytes_duration_and_flags():
    (flow,) = aggregate(
        [packet(10, flags=0x02), packet(10.5, flags=0x18, size=540), packet(11.25, flags=0x11)]
    )

    assert (flow.packets, flow.bytes, flow.frame_bytes) == (3, 620, 662)
    assert (flow.first_seen_ns, flow.last_seen_ns) == (10 * SECOND, int(11.25 * SECOND))
    assert flow.duration_ns == int(1.25 * SECOND)
    assert flow.tcp_flag_names == ["FIN", "SYN", "PSH", "ACK"]
    assert flow.tcp_flag_counts == [1, 1, 0, 1, 2, 0, 0, 0]  # FIN SYN RST PSH ACK URG ECE CWR


def test_idle_timeout_starts_a_new_flow():
    flows = aggregate([packet(0), packet(10), packet(45)], idle=30)

    assert [(f.packets, f.end_reason) for f in flows] == [
        (2, "idle_timeout"),
        (1, "end_of_capture"),
    ]


def test_gap_equal_to_the_idle_timeout_keeps_the_flow():
    flows = aggregate([packet(0), packet(30)], idle=30)

    assert [f.packets for f in flows] == [2]


def test_active_timeout_cuts_long_flows():
    flows = aggregate([packet(t) for t in range(0, 300, 10)], idle=30, active=120)

    assert [(f.packets, f.end_reason) for f in flows] == [
        (12, "active_timeout"),
        (12, "active_timeout"),
        (6, "end_of_capture"),
    ]
    assert all(f.duration_ns < 120 * SECOND for f in flows)


def test_full_flow_table_ends_the_least_recently_active_flow():
    flows = aggregate([packet(0, sport=1), packet(1, sport=2), packet(2, sport=3)], max_flows=2)

    assert [(f.key.src_port, f.end_reason) for f in flows] == [
        (1, "flow_table_full"),
        (2, "end_of_capture"),
        (3, "end_of_capture"),
    ]


def test_out_of_order_packets_extend_the_flow_both_ways():
    (flow,) = aggregate([packet(5), packet(4), packet(6)])

    assert (flow.first_seen_ns, flow.last_seen_ns, flow.packets) == (4 * SECOND, 6 * SECOND, 3)


def test_flush_returns_flows_oldest_first():
    flows = aggregate([packet(2, sport=2), packet(1, sport=1)])

    assert [f.key.src_port for f in flows] == [1, 2]
