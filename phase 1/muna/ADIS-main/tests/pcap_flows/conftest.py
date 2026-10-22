from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
SENSOR = "adis-lab-sensor"

# The 13 directional flows in lab_sample.pcap(ng), keyed by
# (ip_version, src, dst, protocol, src_port, dst_port):
# (packets, IP bytes, frame bytes, duration ns, TCP flags, end reason)
EXPECTED_FLOWS = {
    (4, "192.0.2.10", "198.51.100.20", 6, 51000, 443): (
        6, 340, 424, 71_000_000, ["FIN", "SYN", "PSH", "ACK"], "idle_timeout"),
    (4, "198.51.100.20", "192.0.2.10", 6, 443, 51000): (
        3, 620, 662, 60_000_000, ["FIN", "SYN", "PSH", "ACK"], "idle_timeout"),
    (4, "192.0.2.10", "203.0.113.53", 17, 53000, 53): (
        2, 116, 144, 500_000_000, [], "idle_timeout"),
    (4, "203.0.113.53", "192.0.2.10", 17, 53, 53000): (1, 88, 102, 0, [], "idle_timeout"),
    (6, "2001:db8::10", "2001:db8::20", 6, 50000, 80): (1, 60, 74, 0, ["SYN"], "idle_timeout"),
    (6, "2001:db8::20", "2001:db8::10", 6, 80, 50000): (
        1, 60, 74, 0, ["RST", "ACK"], "idle_timeout"),
    (6, "2001:db8::10", "2001:db8::30", 17, 5353, 5353): (1, 76, 90, 0, [], "idle_timeout"),
    (4, "192.0.2.10", "198.51.100.20", 1, None, None): (1, 60, 74, 0, [], "idle_timeout"),
    (4, "198.51.100.20", "192.0.2.10", 1, None, None): (1, 60, 74, 0, [], "idle_timeout"),
    (4, "192.0.2.10", "198.51.100.99", 47, None, None): (1, 44, 58, 0, [], "idle_timeout"),
    (4, "192.0.2.30", "192.0.2.40", 17, 40000, 9999): (1, 38, 56, 0, [], "idle_timeout"),
    (4, "192.0.2.10", "198.51.100.20", 17, None, None): (1, 120, 134, 0, [], "idle_timeout"),
}
# The A:53000 -> C:53 UDP tuple appears again 98.5 s after its last packet: a second flow.
LATE_UDP_FLOW = (
    (4, "192.0.2.10", "203.0.113.53", 17, 53000, 53),
    (1, 58, 72, 0, [], "end_of_capture"),
)


@pytest.fixture(params=["lab_sample.pcap", "lab_sample.pcapng"])
def capture(request) -> Path:
    return FIXTURES / request.param


@pytest.fixture
def pcap_file() -> Path:
    return FIXTURES / "lab_sample.pcap"
