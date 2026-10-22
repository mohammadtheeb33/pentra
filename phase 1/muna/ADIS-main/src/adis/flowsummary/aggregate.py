"""Aggregate normalized network_flows events into windowed traffic summaries.

Summaries describe observed traffic only. They are not a security assessment: nothing here
classifies hosts or traffic as good or bad.

Counting rules (also stated in every summary under "counting"):

* Each event is counted once per window, by event_uid (exact duplicates are skipped).
* When several exporters report the same directional 5-tuple in one window, only one
  exporter's records are counted (configured priority, then unsampled, then most bytes); the
  rest are reported as overlapping observations. NAT, sampling and different export timing can
  still make the same conversation look different at two exporters, so overlap removal is
  best-effort.
* "observed" packets/bytes are as exported. "estimated" multiplies them by the exporter's
  sampling interval; records with unknown sampling are counted as observed. Flow counts are
  never scaled: packet sampling does not reveal how many flows were missed.
* Bidirectional records contribute their forward counts to source->destination and their
  reverse counts to destination->source.
"""

import hashlib
import hmac
import ipaddress
import os
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from adis.flowsummary.config import SummaryConfig

SUMMARY_TYPE = "adis.network_flow_summary.v1"
SUMMARY_LABEL = (
    "Traffic summary of observed network flow metadata. It is not a security assessment and "
    "covers only traffic seen by the listed exporters."
)
LIMITATIONS = [
    "Only traffic crossing an interface of a reporting exporter is included; traffic inside "
    "one VLAN or switch that no exporter sees is missing.",
    "Sampled exporters report a fraction of packets; estimates scale packets/bytes by the "
    "sampling interval but cannot recover missed flows.",
    "Overlap removal matches identical directional 5-tuples; NAT or asymmetric routing can "
    "make one conversation look different at two exporters, so it may still be counted twice "
    "or in one direction only.",
    "A long flow is counted in the window where its record ended; exporters split long flows "
    "by their active timeout.",
    "Encrypted traffic is summarized by addresses, ports and volumes only; contents are never "
    "available.",
]
PROTOCOL_GROUPS = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp"}
IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def _ns(text: Any) -> int | None:
    if not isinstance(text, str):
        return None
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        return None
    return int(moment.timestamp() * 1_000_000_000)


def _iso(ns: int) -> str:
    return datetime.fromtimestamp(ns / 1e9, UTC).isoformat().replace("+00:00", "Z")


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


@dataclass(frozen=True, slots=True)
class Observation:
    uid: str
    exporter: str
    time_ns: int
    src: IPAddress
    dst: IPAddress
    protocol: int
    src_port: int | None
    dst_port: int | None
    packets: int
    bytes: int
    rev_packets: int
    rev_bytes: int
    bidirectional: bool
    sampling_interval: int | None  # None: unknown
    vlan: int | None

    @property
    def key(self) -> tuple[Any, ...]:
        return (self.src, self.dst, self.protocol, self.src_port, self.dst_port)

    @property
    def scale(self) -> int:
        return self.sampling_interval or 1


def observation_from_event(event: Mapping[str, Any], config: SummaryConfig) -> Observation | None:
    """The fields a summary needs, or None if the event is not a usable flow."""
    if event.get("category") != "network_flows":
        return None
    if event.get("source") not in config.include_sources:
        return None
    metadata = event.get("metadata")
    if not isinstance(metadata, Mapping):
        return None
    try:
        src = ipaddress.ip_address(str(event.get("source_ip")))
        dst = ipaddress.ip_address(str(event.get("destination_ip")))
    except ValueError:
        return None
    if config.time_basis == "flow_end":
        time_ns = _ns(metadata.get("flow_end") or metadata.get("last_seen")) or _ns(
            event.get("timestamp")
        )
    else:
        time_ns = _ns(metadata.get("observation_time")) or _ns(event.get("timestamp"))
    protocol = metadata.get("protocol_number")
    if time_ns is None or not isinstance(protocol, int):
        return None

    exported = event.get("source") == "network_flow_collector"
    sampling = metadata.get("sampling_interval") if exported else 1  # captures see every packet
    packets, octets = _count(metadata.get("packets")), _count(metadata.get("bytes"))
    if not octets and not packets:  # firewall-style records carry initiator counters instead
        packets, octets = (
            _count(metadata.get("initiator_packets")),
            _count(metadata.get("initiator_bytes")),
        )
    rev_packets = _count(metadata.get("reverse_packets")) or _count(
        metadata.get("responder_packets")
    )
    rev_bytes = _count(metadata.get("reverse_bytes")) or _count(metadata.get("responder_bytes"))
    src_port, dst_port = metadata.get("source_port"), metadata.get("destination_port")
    return Observation(
        uid=str(event.get("event_uid")),
        exporter=str(metadata.get("exporter_id") or event.get("hostname")),
        time_ns=time_ns,
        src=src,
        dst=dst,
        protocol=protocol,
        src_port=src_port if isinstance(src_port, int) else None,
        dst_port=dst_port if isinstance(dst_port, int) else None,
        packets=packets,
        bytes=octets,
        rev_packets=rev_packets,
        rev_bytes=rev_bytes,
        bidirectional=metadata.get("direction_model") == "bidirectional",
        sampling_interval=sampling if isinstance(sampling, int) and sampling >= 1 else None,
        vlan=metadata.get("vlan_id") if isinstance(metadata.get("vlan_id"), int) else None,
    )


class Anonymizer:
    def __init__(self, config: SummaryConfig) -> None:
        self.settings = config.anonymization
        self.note: str | None = None
        self._key = b""
        if self.settings.mode == "hash":
            key = os.environ.get(self.settings.hash_key_env, "")
            if key:
                self._key = key.encode()
                self.note = "IP addresses are keyed HMAC-SHA256 pseudonyms."
            else:
                self._key = os.urandom(32)
                env = self.settings.hash_key_env
                self.note = (
                    f"IP addresses are pseudonyms with a random per-run key ({env} not set): "
                    "they cannot be compared across runs."
                )
        elif self.settings.mode == "truncate":
            self.note = (
                f"IP addresses are truncated to /{self.settings.ipv4_prefix} (IPv4) and "
                f"/{self.settings.ipv6_prefix} (IPv6) networks."
            )

    def __call__(self, address: IPAddress) -> str:
        mode = self.settings.mode
        if mode == "none":
            return str(address)
        if mode == "truncate":
            settings = self.settings
            prefix = settings.ipv4_prefix if address.version == 4 else settings.ipv6_prefix
            return str(ipaddress.ip_network(f"{address}/{prefix}", strict=False))
        digest = hmac.new(self._key, address.packed, hashlib.sha256).hexdigest()
        return f"ip-{digest[:16]}"


@dataclass
class Stat:
    flows: int = 0
    packets_observed: int = 0
    bytes_observed: int = 0
    packets_estimated: int = 0
    bytes_estimated: int = 0

    def add(self, packets: int, octets: int, scale: int, *, flow: bool) -> None:
        self.flows += int(flow)
        self.packets_observed += packets
        self.bytes_observed += octets
        self.packets_estimated += packets * scale
        self.bytes_estimated += octets * scale

    def as_dict(self) -> dict[str, int]:
        return {
            "flows": self.flows,
            "packets_observed": self.packets_observed,
            "bytes_observed": self.bytes_observed,
            "packets_estimated": self.packets_estimated,
            "bytes_estimated": self.bytes_estimated,
        }


@dataclass
class Window:
    size: int
    start_ns: int
    flows: dict[tuple[Any, ...], dict[str, list[Observation]]] = field(
        default_factory=lambda: defaultdict(lambda: defaultdict(list))
    )
    uids: set[str] = field(default_factory=set)
    duplicates: int = 0

    @property
    def end_ns(self) -> int:
        return self.start_ns + self.size * 1_000_000_000

    def add(self, observation: Observation) -> None:
        if observation.uid in self.uids:
            self.duplicates += 1
            return
        self.uids.add(observation.uid)
        self.flows[observation.key][observation.exporter].append(observation)


class SummaryEngine:
    """Assigns flows to windows and turns closed windows into summaries."""

    def __init__(self, config: SummaryConfig, *, generated_at: Any = None) -> None:
        self.config = config
        self.anonymize = Anonymizer(config)
        self.windows: dict[int, dict[int, Window]] = {size: {} for size in config.window_seconds}
        self.closed_until: dict[int, int] = dict.fromkeys(config.window_seconds, 0)
        self.late_events: Counter[int] = Counter()
        self.events_read = 0
        self.events_ignored = 0
        self.newest_ns = 0
        self._generated_at = generated_at or (lambda: datetime.now(UTC))

    def add(self, event: Mapping[str, Any]) -> None:
        self.events_read += 1
        observation = observation_from_event(event, self.config)
        if observation is None:
            self.events_ignored += 1
            return
        self.add_observation(observation)

    def add_observation(self, observation: Observation) -> None:
        self.newest_ns = max(self.newest_ns, observation.time_ns)
        for size, windows in self.windows.items():
            width = size * 1_000_000_000
            start = observation.time_ns // width * width
            if start + width <= self.closed_until[size]:
                self.late_events[size] += 1  # its window was already reported
                continue
            window = windows.get(start)
            if window is None:
                window = windows[start] = Window(size, start)
            window.add(observation)

    def close_ready(self) -> list[dict[str, Any]]:
        """Summaries of windows that ended at least allowed_lateness before the newest flow."""
        watermark = self.newest_ns - int(self.config.allowed_lateness_seconds * 1e9)
        return self._close(lambda window: window.end_ns <= watermark)

    def close_all(self) -> list[dict[str, Any]]:
        return self._close(lambda window: True)

    def _close(self, ready: Any) -> list[dict[str, Any]]:
        summaries = []
        for size, windows in self.windows.items():
            for start in sorted(windows):
                window = windows[start]
                if not ready(window):
                    continue
                del windows[start]
                self.closed_until[size] = max(self.closed_until[size], window.end_ns)
                summaries.append(self.summarize(window, late=self.late_events.pop(size, 0)))
        return summaries

    # -- one window -----------------------------------------------------------------------

    def _choose(self, by_exporter: Mapping[str, list[Observation]]) -> str:
        priority = self.config.exporter_priority

        def rank(exporter: str) -> tuple[int, int, int]:
            records = by_exporter[exporter]
            intervals = {record.sampling_interval for record in records}
            sampled = any(i and i > 1 for i in intervals)
            sampling_rank = 2 if intervals == {1} else (0 if sampled else 1)
            volume = sum((r.bytes + r.rev_bytes) * r.scale for r in records)
            return priority.get(exporter, 0), sampling_rank, volume

        return max(by_exporter, key=rank)

    def summarize(self, window: Window, *, late: int = 0) -> dict[str, Any]:
        counted: list[Observation] = []
        suppressed = 0
        exporters_seen: set[str] = set()
        for by_exporter in window.flows.values():
            exporters_seen.update(by_exporter)
            if self.config.dedup_across_exporters and len(by_exporter) > 1:
                chosen = self._choose(by_exporter)
                counted.extend(by_exporter[chosen])
                suppressed += sum(len(v) for e, v in by_exporter.items() if e != chosen)
            else:
                for records in by_exporter.values():
                    counted.extend(records)
        return self._report(window, counted, suppressed, exporters_seen, late)

    def _subnet(self, address: IPAddress) -> str:
        best: tuple[int, str] | None = None
        for subnet in self.config.subnets:
            if address.version == subnet.cidr.version and address in subnet.cidr:
                if best is None or subnet.cidr.prefixlen > best[0]:
                    best = (subnet.cidr.prefixlen, subnet.name)
        return best[1] if best else "(not in a listed subnet)"

    def _internal(self, address: IPAddress) -> bool:
        return any(
            address.version == network.version and address in network
            for network in self.config.internal_networks
        )

    def _report(
        self,
        window: Window,
        counted: list[Observation],
        suppressed: int,
        exporters_seen: set[str],
        late: int,
    ) -> dict[str, Any]:
        top_n = self.config.top_n
        total = Stat()
        by_protocol: dict[str, Stat] = defaultdict(Stat)
        other_numbers: Counter[int] = Counter()
        pairs: dict[tuple[IPAddress, IPAddress], Stat] = defaultdict(Stat)
        sent: dict[IPAddress, Stat] = defaultdict(Stat)
        received: dict[IPAddress, Stat] = defaultdict(Stat)
        flows_from: Counter[IPAddress] = Counter()
        flows_to: Counter[IPAddress] = Counter()
        ports: Counter[tuple[str, int]] = Counter()
        by_vlan: dict[str, Stat] = defaultdict(Stat)
        subnet_from: dict[str, Stat] = defaultdict(Stat)
        subnet_to: dict[str, Stat] = defaultdict(Stat)
        between: dict[tuple[str, str], Stat] = defaultdict(Stat)
        zones: dict[str, Stat] = defaultdict(Stat)
        per_exporter: dict[str, Stat] = defaultdict(Stat)
        sampling = Counter()
        bidirectional = 0

        for flow in counted:
            scale = flow.scale
            if flow.sampling_interval is None:
                sampling["unknown_sampling_records"] += 1
            elif flow.sampling_interval > 1:
                sampling["sampled_records"] += 1
            else:
                sampling["unsampled_records"] += 1
            bidirectional += flow.bidirectional
            group = PROTOCOL_GROUPS.get(flow.protocol, "other")
            if group == "other":
                other_numbers[flow.protocol] += 1
            vlan = str(flow.vlan) if flow.vlan is not None else "not_exported"
            both_packets, both_bytes = flow.packets + flow.rev_packets, flow.bytes + flow.rev_bytes
            for stat in (total, by_protocol[group], per_exporter[flow.exporter], by_vlan[vlan]):
                stat.add(both_packets, both_bytes, scale, flow=True)
            flows_from[flow.src] += 1
            flows_to[flow.dst] += 1
            if flow.dst_port is not None:
                ports[(PROTOCOL_GROUPS.get(flow.protocol, str(flow.protocol)), flow.dst_port)] += 1

            legs = [(flow.src, flow.dst, flow.packets, flow.bytes, True)]
            if flow.rev_packets or flow.rev_bytes:
                legs.append((flow.dst, flow.src, flow.rev_packets, flow.rev_bytes, False))
            for a, b, packets, octets, first in legs:
                pairs[(a, b)].add(packets, octets, scale, flow=first)
                sent[a].add(packets, octets, scale, flow=first)
                received[b].add(packets, octets, scale, flow=first)
                net_a, net_b = self._subnet(a), self._subnet(b)
                subnet_from[net_a].add(packets, octets, scale, flow=first)
                subnet_to[net_b].add(packets, octets, scale, flow=first)
                between[(net_a, net_b)].add(packets, octets, scale, flow=first)
                if self.config.internal_networks:
                    zone = (
                        f"{'internal' if self._internal(a) else 'external'}_to_"
                        f"{'internal' if self._internal(b) else 'external'}"
                    )
                    zones[zone].add(packets, octets, scale, flow=first)

        ip = self.anonymize

        def ranked(stats: Mapping[Any, Stat], label: Any, limit: int = top_n) -> list[dict]:
            order = sorted(stats.items(), key=lambda kv: (-kv[1].bytes_estimated, -kv[1].flows))
            return [label(key) | stat.as_dict() for key, stat in order[:limit]]

        hosts = set(sent) | set(received)
        host_rows = sorted(
            hosts,
            key=lambda h: -(sent[h].bytes_estimated + received[h].bytes_estimated),
        )[:top_n]
        expected = set(self.config.expected_exporters)
        notes = [SUMMARY_LABEL]
        if ip.note:
            notes.append(ip.note)
        return {
            "summary_type": SUMMARY_TYPE,
            "window": {
                "start": _iso(window.start_ns),
                "end": _iso(window.end_ns),
                "seconds": window.size,
                "time_basis": self.config.time_basis,
            },
            "generated_at": self._generated_at().isoformat().replace("+00:00", "Z"),
            "notes": notes,
            "data": {
                "records_in_window": sum(
                    len(records) for by in window.flows.values() for records in by.values()
                ),
                "records_counted": len(counted),
                "duplicate_events_skipped": window.duplicates,
                "overlapping_observations_suppressed": suppressed,
                "late_events_after_window_closed": late,
            },
            "counting": {
                "flows": "records counted once after duplicate and overlap removal; never "
                "scaled by sampling",
                "observed": "packets/bytes as exported",
                "estimated": "observed x sampling interval; unknown sampling counted as observed",
                **{key: sampling.get(key, 0) for key in (
                    "unsampled_records", "sampled_records", "unknown_sampling_records",
                )},  # fmt: skip
                "bidirectional_records": bidirectional,
                "limitations": LIMITATIONS,
            },
            "coverage": {
                "exporters_reporting": sorted(exporters_seen),
                "expected_exporters_missing": sorted(expected - exporters_seen),
                "per_exporter_counted": {e: s.as_dict() for e, s in sorted(per_exporter.items())},
            },
            "overview": {
                **total.as_dict(),
                "unique_source_ips": len(flows_from),
                "unique_destination_ips": len(flows_to),
                "active_exporters": len(exporters_seen),
                "by_protocol": {name: stat.as_dict() for name, stat in sorted(by_protocol.items())},
            },
            "device_communication": {
                "top_pairs": ranked(
                    pairs, lambda k: {"source": ip(k[0]), "destination": ip(k[1])}
                ),
                "flows_per_source_ip": [
                    {"ip": ip(a), "flows": n} for a, n in flows_from.most_common(top_n)
                ],
                "flows_per_destination_ip": [
                    {"ip": ip(a), "flows": n} for a, n in flows_to.most_common(top_n)
                ],
                "most_active_hosts": [
                    {
                        "ip": ip(h),
                        "bytes_sent_estimated": sent[h].bytes_estimated,
                        "bytes_received_estimated": received[h].bytes_estimated,
                        "bytes_sent_observed": sent[h].bytes_observed,
                        "bytes_received_observed": received[h].bytes_observed,
                        "flows_as_source": flows_from[h],
                        "flows_as_destination": flows_to[h],
                    }
                    for h in host_rows
                ],
            },
            "segments": {
                "by_vlan": ranked(by_vlan, lambda k: {"vlan": k}, limit=10_000),
                "by_subnet_sent": ranked(subnet_from, lambda k: {"subnet": k}, limit=10_000),
                "by_subnet_received": ranked(subnet_to, lambda k: {"subnet": k}, limit=10_000),
                "between_subnets": ranked(
                    between,
                    lambda k: {"from": k[0], "to": k[1], "same_subnet": k[0] == k[1]},
                    limit=10_000,
                ),
                "internal_external": (
                    {zone: stat.as_dict() for zone, stat in sorted(zones.items())}
                    if self.config.internal_networks
                    else "not computed: internal_networks is not configured"
                ),
            },
            "top_talkers": {
                "sources_by_bytes": ranked(sent, lambda k: {"ip": ip(k)}),
                "destinations_by_bytes": ranked(received, lambda k: {"ip": ip(k)}),
                "sources_by_flows": [
                    {"ip": ip(a), "flows": n} for a, n in flows_from.most_common(top_n)
                ],
                "destination_ports": [
                    {"transport": transport, "port": port, "flows": n}
                    for (transport, port), n in ports.most_common(top_n)
                ],
            },
            "protocols": {
                "tcp": by_protocol["tcp"].as_dict(),
                "udp": by_protocol["udp"].as_dict(),
                "icmp": by_protocol["icmp"].as_dict(),
                "other": by_protocol["other"].as_dict()
                | {"by_protocol_number": {str(k): v for k, v in sorted(other_numbers.items())}},
            },
        }


def summarize_events(
    events: Iterable[Mapping[str, Any]], config: SummaryConfig
) -> list[dict[str, Any]]:
    """All window summaries for a finite set of events."""
    engine = SummaryEngine(config)
    for event in events:
        engine.add(event)
    return engine.close_all()
