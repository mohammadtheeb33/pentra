"""Aggregate packets into directional 5-tuple flows.

A flow is all packets with the same (source IP, destination IP, protocol, source port,
destination port), in one direction: A->B and B->A are two flows, as in NetFlow. A flow ends
when no packet arrived for ``idle_timeout`` (idle_timeout), when it has lasted
``active_timeout`` (active_timeout; later packets start a new flow), when the flow table is
full (flow_table_full), at the end of a capture file (end_of_capture) or when a live capture
stops (capture_stopped). Time is the packets' capture time; live capture also advances it
with the clock.
"""

from collections import OrderedDict
from dataclasses import dataclass, field

from adis.collectors.pcap.packets import PacketMeta

TCP_FLAG_NAMES = ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")  # bit 0 upwards


@dataclass(frozen=True, slots=True)
class FlowKey:
    ip_version: int
    src_ip: str
    dst_ip: str
    protocol: int
    src_port: int | None
    dst_port: int | None


@dataclass(slots=True)
class Flow:
    key: FlowKey
    first_seen_ns: int
    last_seen_ns: int
    packets: int = 0
    bytes: int = 0  # sum of IP packet lengths
    frame_bytes: int = 0  # sum of frame lengths on the wire
    tcp_flags: int = 0  # OR of all TCP flags seen
    tcp_flag_counts: list[int] = field(default_factory=lambda: [0] * 8)
    fragments: int = 0
    end_reason: str | None = None

    @property
    def duration_ns(self) -> int:
        return self.last_seen_ns - self.first_seen_ns

    @property
    def tcp_flag_names(self) -> list[str]:
        return [name for bit, name in enumerate(TCP_FLAG_NAMES) if self.tcp_flags & (1 << bit)]

    def add(self, packet: PacketMeta) -> None:
        self.first_seen_ns = min(self.first_seen_ns, packet.timestamp_ns)
        self.last_seen_ns = max(self.last_seen_ns, packet.timestamp_ns)
        self.packets += 1
        self.bytes += packet.ip_length
        self.frame_bytes += packet.wire_length
        if packet.fragment:
            self.fragments += 1
        if packet.tcp_flags is not None:
            self.tcp_flags |= packet.tcp_flags
            for bit in range(8):
                if packet.tcp_flags & (1 << bit):
                    self.tcp_flag_counts[bit] += 1


def flow_key(packet: PacketMeta) -> FlowKey:
    return FlowKey(
        packet.ip_version,
        packet.src_ip,
        packet.dst_ip,
        packet.protocol,
        packet.src_port,
        packet.dst_port,
    )


class FlowAggregator:
    """Keeps active flows and returns each one when it ends.

    Flows are kept in order of their latest packet, so ending idle flows only looks at the
    oldest ones. Memory is bounded by ``max_flows``.
    """

    def __init__(self, *, idle_timeout: float, active_timeout: float, max_flows: int) -> None:
        self._idle_ns = int(idle_timeout * 1_000_000_000)
        self._active_ns = int(active_timeout * 1_000_000_000)
        self._max_flows = max_flows
        self._flows: OrderedDict[FlowKey, Flow] = OrderedDict()
        self._now_ns = 0  # latest packet time seen

    @property
    def active_flows(self) -> int:
        return len(self._flows)

    def add(self, packet: PacketMeta) -> list[Flow]:
        """Account for ``packet``; return the flows that ended because of it."""
        self._now_ns = max(self._now_ns, packet.timestamp_ns)
        ended = self._end_idle_flows()
        key = flow_key(packet)
        flow = self._flows.get(key)
        if flow is not None and packet.timestamp_ns - flow.first_seen_ns >= self._active_ns:
            flow.end_reason = "active_timeout"
            ended.append(self._flows.pop(key))
            flow = None
        if flow is None:
            if len(self._flows) >= self._max_flows:
                _, oldest = self._flows.popitem(last=False)
                oldest.end_reason = "flow_table_full"
                ended.append(oldest)
            flow = Flow(key, packet.timestamp_ns, packet.timestamp_ns)
            self._flows[key] = flow
        else:
            self._flows.move_to_end(key)
        flow.add(packet)
        return ended

    def advance(self, now_ns: int) -> list[Flow]:
        """Move the clock to ``now_ns`` without a packet; return flows that went idle.

        Live capture calls this regularly, so quiet flows end even when no packets arrive.
        """
        self._now_ns = max(self._now_ns, now_ns)
        return self._end_idle_flows()

    def flush(self, reason: str = "end_of_capture") -> list[Flow]:
        """End all remaining flows, oldest first (end of the file, or capture stopped)."""
        remaining = sorted(self._flows.values(), key=lambda flow: flow.first_seen_ns)
        for flow in remaining:
            flow.end_reason = reason
        self._flows.clear()
        return remaining

    def _end_idle_flows(self) -> list[Flow]:
        ended = []
        while self._flows:
            oldest = next(iter(self._flows.values()))
            if self._now_ns - oldest.last_seen_ns <= self._idle_ns:
                break
            oldest.end_reason = "idle_timeout"
            ended.append(self._flows.pop(oldest.key))
        return ended
