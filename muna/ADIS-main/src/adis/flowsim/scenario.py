"""SYNTHETIC campus-lab scenario: four simulated exporters and their export packets.

Everything here is made-up test data. Hosts use private lab ranges (10.10-10.40.0.0/24) and
documentation ranges (198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32); the exporters send from
loopback addresses (127.0.0.11-14) of this computer. No real device or network is involved.

    lab-edge-router      127.0.0.11  IPFIX, observation domain 1, unsampled, internet edge
    lab-core-switch      127.0.0.12  NetFlow v9, source id 7, 1-in-100 random sampling, VLANs
    lab-branch-firewall  127.0.0.13  IPFIX biflow (RFC 5103 reverse counters), domain 3
    lab-access-router    127.0.0.14  NetFlow v5, building B

``edge_cases`` adds the situations a collector must survive: a truncated message, data for an
unknown template, an IPFIX template change, a NetFlow v9 exporter restart, a re-sent
(duplicate) packet, packets out of order, and a packet from an exporter that is not authorized.
"""

from collections.abc import Sequence
from dataclasses import dataclass, field

from adis.flowsim.encode import (
    REVERSE_PEN,
    FieldSpec,
    V5Record,
    data_set,
    ipfix_message,
    ipfix_options_template_set,
    ipfix_template_set,
    netflow_v5,
    netflow_v9,
    v9_options_template_flowset,
    v9_template_flowset,
)

SYNTHETIC_LABEL = "SYNTHETIC TEST DATA (simulated exporters on 127.0.0.x, made-up hosts)"
UNAUTHORIZED_SOURCE = "127.0.0.99"

EDGE = "127.0.0.11"
CORE = "127.0.0.12"
FIREWALL = "127.0.0.13"
ACCESS = "127.0.0.14"

EXPORTERS = {
    EDGE: ("lab-edge-router", "router", "ipfix"),
    CORE: ("lab-core-switch", "switch", "netflow_v9"),
    FIREWALL: ("lab-branch-firewall", "firewall", "ipfix"),
    ACCESS: ("lab-access-router", "router", "netflow_v5"),
}

TCP_SYN, TCP_FIN, TCP_ACK, TCP_PSH = 0x02, 0x01, 0x10, 0x08
TCP_SESSION = TCP_SYN | TCP_ACK | TCP_PSH | TCP_FIN

# IPFIX templates of the edge router
EDGE_V4 = [
    FieldSpec(8, 4), FieldSpec(12, 4), FieldSpec(7, 2), FieldSpec(11, 2), FieldSpec(4, 1),
    FieldSpec(6, 2), FieldSpec(1, 8), FieldSpec(2, 8), FieldSpec(152, 8), FieldSpec(153, 8),
    FieldSpec(10, 4), FieldSpec(14, 4), FieldSpec(58, 2), FieldSpec(61, 1), FieldSpec(136, 1),
]  # fmt: skip
EDGE_V6 = [
    FieldSpec(27, 16), FieldSpec(28, 16), FieldSpec(7, 2), FieldSpec(11, 2), FieldSpec(4, 1),
    FieldSpec(6, 2), FieldSpec(1, 8), FieldSpec(2, 8), FieldSpec(152, 8), FieldSpec(153, 8),
    FieldSpec(10, 4), FieldSpec(14, 4), FieldSpec(61, 1), FieldSpec(136, 1),
]  # fmt: skip
EDGE_ICMP = [
    FieldSpec(8, 4), FieldSpec(12, 4), FieldSpec(4, 1), FieldSpec(32, 2), FieldSpec(1, 8),
    FieldSpec(2, 8), FieldSpec(152, 8), FieldSpec(153, 8), FieldSpec(10, 4), FieldSpec(14, 4),
]  # fmt: skip
# Template 256 after the change: VLAN, direction and end reason are no longer exported.
EDGE_V4_CHANGED = [
    FieldSpec(8, 4), FieldSpec(12, 4), FieldSpec(7, 2), FieldSpec(11, 2), FieldSpec(4, 1),
    FieldSpec(6, 2), FieldSpec(1, 8), FieldSpec(2, 8), FieldSpec(152, 8), FieldSpec(153, 8),
    FieldSpec(10, 4), FieldSpec(14, 4),
]  # fmt: skip

# NetFlow v9 templates of the core switch
CORE_DATA = [
    FieldSpec(8, 4), FieldSpec(12, 4), FieldSpec(7, 2), FieldSpec(11, 2), FieldSpec(4, 1),
    FieldSpec(6, 1), FieldSpec(1, 4), FieldSpec(2, 4), FieldSpec(22, 4), FieldSpec(21, 4),
    FieldSpec(10, 2), FieldSpec(14, 2), FieldSpec(58, 2), FieldSpec(59, 2),
]  # fmt: skip
CORE_SAMPLING_SCOPE = [FieldSpec(1, 4)]  # scope: system
CORE_SAMPLING_OPTIONS = [FieldSpec(34, 4), FieldSpec(35, 1)]  # interval, algorithm

# IPFIX biflow template of the branch firewall
FIREWALL_BIFLOW = [
    FieldSpec(8, 4), FieldSpec(12, 4), FieldSpec(7, 2), FieldSpec(11, 2), FieldSpec(4, 1),
    FieldSpec(1, 8), FieldSpec(2, 8),
    FieldSpec(1, 8, REVERSE_PEN), FieldSpec(2, 8, REVERSE_PEN),
    FieldSpec(152, 8), FieldSpec(153, 8), FieldSpec(239, 1), FieldSpec(136, 1),
    FieldSpec(10, 4), FieldSpec(14, 4),
]  # fmt: skip
FIREWALL_SAMPLING_SCOPE = [FieldSpec(149, 4)]  # observationDomainId
FIREWALL_SAMPLING_OPTIONS = [FieldSpec(305, 4), FieldSpec(306, 4)]  # packet interval / space


@dataclass(frozen=True)
class ExportPacket:
    source: str  # loopback address the simulated exporter sends from
    payload: bytes
    note: str


@dataclass
class Scenario:
    """Builds the packets; ``now`` (Unix seconds) is the simulated export time."""

    now: int
    packets: list[ExportPacket] = field(default_factory=list)
    _ipfix_seq: dict[tuple[str, int], int] = field(default_factory=dict)
    _v9_seq: int = 0
    _v5_seq: int = 1000

    def ms(self, seconds_ago: float) -> int:
        return int((self.now - seconds_ago) * 1000)

    # -- per-protocol helpers --------------------------------------------------------------

    def ipfix(self, source: str, domain: int, sets: Sequence[bytes], records: int, note: str):
        key = (source, domain)
        sequence = self._ipfix_seq.get(key, 0)
        payload = ipfix_message(sets, export_time=self.now, sequence=sequence, domain_id=domain)
        self._ipfix_seq[key] = sequence + records
        self.packets.append(ExportPacket(source, payload, note))
        return payload

    def v9(self, flowsets: Sequence[bytes], records: int, note: str, *, uptime_ms: int):
        payload = netflow_v9(
            flowsets,
            record_count=records,
            sys_uptime_ms=uptime_ms,
            unix_secs=self.now,
            sequence=self._v9_seq,
            source_id=7,
        )
        self._v9_seq += 1
        self.packets.append(ExportPacket(CORE, payload, note))
        return payload

    def v5(self, records: Sequence[V5Record], note: str, *, uptime_ms: int):
        payload = netflow_v5(
            records,
            sys_uptime_ms=uptime_ms,
            unix_secs=self.now,
            flow_sequence=self._v5_seq,
            engine_type=0,
            engine_id=4,
        )
        self._v5_seq += len(records)
        self.packets.append(ExportPacket(ACCESS, payload, note))
        return payload


CORE_UPTIME_MS = 86_400_000 + 123_456  # the simulated core switch booted about a day ago
ACCESS_UPTIME_MS = 3 * 86_400_000 + 7_000


def build(now: int, *, edge_cases: bool = False) -> list[ExportPacket]:
    """All packets of the synthetic scenario, in sending order."""
    s = Scenario(now)

    # Edge router (IPFIX, unsampled): templates, then data.
    s.ipfix(
        EDGE, 1, [ipfix_template_set({256: EDGE_V4, 257: EDGE_V6, 258: EDGE_ICMP})], 0,
        "edge router templates",
    )
    s.ipfix(
        EDGE,
        1,
        [
            data_set(256, EDGE_V4, [
                ("10.10.0.21", "198.51.100.80", 51514, 443, 6, TCP_SESSION, 38_000, 42,
                 s.ms(95), s.ms(35), 3, 1, 110, 0, 3),
                ("198.51.100.80", "10.10.0.21", 443, 51514, 6, TCP_SESSION, 82_000, 60,
                 s.ms(95), s.ms(35), 1, 3, 0, 0, 3),
                ("10.20.0.15", "203.0.113.53", 53000, 53, 17, 0, 140, 2,
                 s.ms(80), s.ms(80), 4, 1, 120, 0, 1),
            ]),
            data_set(257, EDGE_V6, [
                ("2001:db8:a::25", "2001:db8:ff::443", 50000, 443, 6, TCP_SESSION, 12_000, 20,
                 s.ms(70), s.ms(40), 5, 1, 0, 3),
            ]),
            data_set(258, EDGE_ICMP, [
                ("10.30.0.5", "203.0.113.9", 1, 0x0800, 252, 3, s.ms(60), s.ms(58), 6, 1),
            ]),
        ],
        5,
        "edge router flows",
    )  # fmt: skip

    # Core switch (NetFlow v9, sampled 1:100): sampling options + template, then data.
    s.v9(
        [
            v9_template_flowset({260: CORE_DATA}),
            v9_options_template_flowset(300, CORE_SAMPLING_SCOPE, CORE_SAMPLING_OPTIONS),
            data_set(300, [*CORE_SAMPLING_SCOPE, *CORE_SAMPLING_OPTIONS], [(0, 100, 2)]),
        ],
        3,
        "core switch templates and sampling options",
        uptime_ms=CORE_UPTIME_MS,
    )
    up = CORE_UPTIME_MS
    s.v9(
        [
            data_set(260, CORE_DATA, [
                ("10.10.0.21", "198.51.100.80", 51514, 443, 6, TCP_ACK | TCP_PSH, 900, 1,
                 up - 90_000, up - 40_000, 11, 1, 110, 0),
                ("10.10.0.33", "10.30.0.5", 50111, 445, 6, TCP_SESSION, 2_100, 3,
                 up - 75_000, up - 50_000, 11, 13, 110, 130),
                ("10.20.0.15", "10.30.0.7", 49200, 22, 6, TCP_SESSION, 400, 2,
                 up - 65_000, up - 20_000, 12, 13, 120, 130),
                ("10.10.0.40", "10.10.0.255", 137, 137, 17, 0, 78, 1,
                 up - 30_000, up - 30_000, 11, 11, 110, 110),
            ]),
        ],
        4,
        "core switch flows (sampled 1:100)",
        uptime_ms=CORE_UPTIME_MS,
    )  # fmt: skip

    # Branch firewall (IPFIX biflow), with a 1:1 sampling statement (unsampled).
    s.ipfix(
        FIREWALL,
        3,
        [
            ipfix_template_set({270: FIREWALL_BIFLOW}),
            ipfix_options_template_set(271, FIREWALL_SAMPLING_SCOPE, FIREWALL_SAMPLING_OPTIONS),
            data_set(271, [*FIREWALL_SAMPLING_SCOPE, *FIREWALL_SAMPLING_OPTIONS], [(3, 1, 0)]),
        ],
        1,
        "branch firewall templates and sampling options",
    )
    s.ipfix(
        FIREWALL,
        3,
        [
            data_set(270, FIREWALL_BIFLOW, [
                ("10.40.0.12", "10.30.0.5", 61000, 443, 6, 1_800, 12, 9_600, 10,
                 s.ms(85), s.ms(25), 1, 3, 2, 1),
                ("10.40.0.13", "198.51.100.25", 55000, 443, 6, 4_000, 30, 60_000, 45,
                 s.ms(120), s.ms(5), 1, 2, 2, 9),
            ]),
        ],
        2,
        "branch firewall biflows",
    )  # fmt: skip

    # Access router (NetFlow v5, unsampled).
    a = ACCESS_UPTIME_MS
    access_packet = s.v5(
        [
            V5Record("10.20.0.31", "10.20.0.32", 6, 5, 1_500, a - 55_000, a - 45_000,
                     52000, 631, TCP_SESSION, 7, 8),
            V5Record("10.20.0.31", "10.30.0.7", 6, 14, 3_200, a - 50_000, a - 15_000,
                     52001, 22, TCP_SESSION, 7, 2),
            V5Record("10.30.0.7", "10.20.0.31", 6, 12, 5_400, a - 50_000, a - 15_000,
                     22, 52001, TCP_SESSION, 2, 7),
        ],
        "access router flows",
        uptime_ms=ACCESS_UPTIME_MS,
    )  # fmt: skip

    if edge_cases:
        _edge_cases(s, access_packet)
    return s.packets


def _edge_cases(s: Scenario, access_packet: bytes) -> None:
    # 1. A truncated IPFIX message: the header claims more bytes than were sent.
    whole = ipfix_message(
        [data_set(256, EDGE_V4, [
            ("10.10.0.50", "198.51.100.80", 51600, 443, 6, TCP_SESSION, 1_000, 4,
             s.ms(30), s.ms(20), 3, 1, 110, 0, 3),
        ])],
        export_time=s.now, sequence=s._ipfix_seq[(EDGE, 1)], domain_id=1,
    )  # fmt: skip
    s.packets.append(ExportPacket(EDGE, whole[:40], "edge case: truncated IPFIX message"))
    s._ipfix_seq[(EDGE, 1)] += 1  # the exporter counted that record as sent

    # 2. Data for a template the collector has never seen (template 999).
    s.ipfix(
        EDGE, 1,
        [data_set(999, EDGE_V4, [
            ("10.10.0.51", "198.51.100.80", 51601, 443, 6, TCP_SESSION, 1_000, 4,
             s.ms(30), s.ms(20), 3, 1, 110, 0, 3),
        ])],
        1, "edge case: data for unknown template 999",
    )  # fmt: skip

    # 3. Template 256 is redefined with fewer fields; the next record uses the new layout.
    s.ipfix(
        EDGE, 1,
        [
            ipfix_template_set({256: EDGE_V4_CHANGED}),
            data_set(256, EDGE_V4_CHANGED, [
                ("10.10.0.22", "198.51.100.81", 51700, 443, 6, TCP_SESSION, 5_000, 9,
                 s.ms(25), s.ms(15), 3, 1),
            ]),
        ],
        1, "edge case: IPFIX template 256 changed",
    )  # fmt: skip

    # 4. The same NetFlow v5 packet arrives twice (duplicate).
    s.packets.append(ExportPacket(ACCESS, access_packet, "edge case: duplicate v5 packet"))

    # 5. Packets out of order: core switch sequence n+1 is sent before n.
    up = CORE_UPTIME_MS + 30_000
    first = s.v9(
        [data_set(260, CORE_DATA, [
            ("10.10.0.60", "10.30.0.5", 50200, 445, 6, TCP_SESSION, 700, 1,
             up - 20_000, up - 10_000, 11, 13, 110, 130),
        ])],
        1, "edge case: v9 packet n", uptime_ms=up,
    )  # fmt: skip
    second = s.v9(
        [data_set(260, CORE_DATA, [
            ("10.10.0.61", "10.30.0.5", 50201, 445, 6, TCP_SESSION, 800, 1,
             up - 20_000, up - 9_000, 11, 13, 110, 130),
        ])],
        1, "edge case: v9 packet n+1", uptime_ms=up,
    )  # fmt: skip
    s.packets[-2], s.packets[-1] = (
        ExportPacket(CORE, second, "edge case: v9 packet n+1 sent first"),
        ExportPacket(CORE, first, "edge case: v9 packet n sent second"),
    )

    # 6. The core switch restarts: uptime and sequence start again; templates are resent.
    s._v9_seq = 0
    restarted_up = 12_000
    s.v9(
        [
            v9_template_flowset({260: CORE_DATA}),
            v9_options_template_flowset(300, CORE_SAMPLING_SCOPE, CORE_SAMPLING_OPTIONS),
            data_set(300, [*CORE_SAMPLING_SCOPE, *CORE_SAMPLING_OPTIONS], [(0, 100, 2)]),
            data_set(260, CORE_DATA, [
                ("10.20.0.16", "10.30.0.7", 49300, 22, 6, TCP_SESSION, 300, 1,
                 restarted_up - 8_000, restarted_up - 2_000, 12, 13, 120, 130),
            ]),
        ],
        4, "edge case: core switch restarted", uptime_ms=restarted_up,
    )  # fmt: skip

    # 7. A packet from an address that is not an authorized exporter.
    s.packets.append(
        ExportPacket(
            UNAUTHORIZED_SOURCE,
            netflow_v5(
                [V5Record("10.99.0.1", "10.99.0.2", 17, 1, 100, 1_000, 2_000, 1234, 53)],
                sys_uptime_ms=5_000, unix_secs=s.now, flow_sequence=1,
            ),
            "edge case: unauthorized exporter",
        )
    )  # fmt: skip
