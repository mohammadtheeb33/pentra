"""A capture much larger than the memory used to process it (streaming check)."""

import struct
import tracemalloc

from adis.collectors.pcap.flows import FlowAggregator
from adis.collectors.pcap.packets import ReadStats, read_packets, scapy_namespace

PACKETS = 8_000
PAYLOAD = 1_400
FLOWS = 40


def write_large_pcap(path) -> None:
    """Write a classic pcap with plain struct packing (fast); zero-byte payloads only."""
    s = scapy_namespace()
    frames = [
        bytes(
            s.Ether(src="02:00:00:00:00:0a", dst="02:00:00:00:00:0b")
            / s.IP(src="192.0.2.10", dst="198.51.100.20")
            / s.UDP(sport=40000 + index, dport=9999)
            / (b"\x00" * PAYLOAD)
        )
        for index in range(FLOWS)
    ]
    with path.open("wb") as out:
        out.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for number in range(PACKETS):
            frame = frames[number % FLOWS]
            seconds, micros = divmod(number * 1000, 1_000_000)  # one packet per millisecond
            out.write(struct.pack("<IIII", 1_790_000_000 + seconds, micros, len(frame), len(frame)))
            out.write(frame)


def test_large_capture_is_processed_with_bounded_memory(tmp_path):
    capture = tmp_path / "large.pcap"
    write_large_pcap(capture)
    file_size = capture.stat().st_size
    stats = ReadStats()
    aggregator = FlowAggregator(idle_timeout=30, active_timeout=120, max_flows=1000)

    tracemalloc.start()
    try:
        flows = []
        for item in read_packets(capture, stats):
            flows += aggregator.add(item)
        flows += aggregator.flush()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert stats.packets == PACKETS
    assert len(flows) == FLOWS
    assert sum(flow.packets for flow in flows) == PACKETS
    assert file_size > 11_000_000
    assert peak < file_size / 4, f"peak {peak:,} bytes for a {file_size:,}-byte file"
