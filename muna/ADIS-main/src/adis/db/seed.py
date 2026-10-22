"""SYNTHETIC development data for adis_db (adis-db seed-synthetic --yes).

Everything written here is made up and labelled data_origin = 'synthetic' (segments, assets,
exporters, events, flows, summaries). It is never loaded automatically and is refused when
ADIS_ENVIRONMENT=production. The data describes an imaginary university network on private
10.x ranges and documentation addresses:

    students wifi 10.10.0.0/16, faculty 10.20.0.0/16, administration 10.25.0.0/16,
    data centre 10.30.0.0/16, monitoring 10.90.0.0/24, branch campus 10.40.0.0/16

Events go through the real code paths: Windows XML fixtures through the collector mappers,
flow records through the flow collector's normalizer. The synthetic traffic covers the hour
before the current full UTC hour, so running it again within the same hour changes nothing
(deterministic event_uids, upserts); a run in a later hour adds that hour's synthetic traffic.
"""

import json
import random
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import text

from adis.collectors.flowcollector.normalize import ExporterInfo, normalize_flow, parse_line
from adis.common.config import Settings
from adis.common.schema import NormalizedSecurityEvent
from adis.db.engine import DbRole, create_db_engine
from adis.db.summaries import store_rows, summarize_range
from adis.db.writer import BatchWriter, KafkaRecord, SegmentIndex
from adis.flowsummary.config import load_summary_config
from adis.kafka.records import event_headers, event_value
from adis.kafka.topics import topic_for

PROJECT_ROOT = Path(__file__).resolve().parents[3]
SEED_NAMESPACE = uuid.UUID("0b6a2f1e-5c7d-4e8a-9b3c-1d2e3f4a5b6c")

SEGMENTS = [
    ("SYNTHETIC students wifi", "10.10.0.0/16", "students", 110),
    ("SYNTHETIC faculty", "10.20.0.0/16", "faculty", 120),
    ("SYNTHETIC administration", "10.25.0.0/16", "administration", 125),
    ("SYNTHETIC data centre", "10.30.0.0/16", "servers", 130),
    ("SYNTHETIC monitoring", "10.90.0.0/24", "monitoring", 190),
    ("SYNTHETIC branch campus", "10.40.0.0/16", "other", 140),
]
ASSETS = [  # identifier, hostname, ip, mac, type, os, segment cidr, earlier ip (DHCP)
    ("inventory:SYN-SRV-WEB01", "syn-srv-web01", "10.30.0.5", "02:00:5e:10:30:05", "server",
     "Linux", "10.30.0.0/16", None),
    ("inventory:SYN-SRV-FILE01", "syn-srv-file01", "10.30.0.7", "02:00:5e:10:30:07", "server",
     "Windows Server 2022", "10.30.0.0/16", None),
    ("inventory:SYN-DC01", "syn-dc01", "10.30.0.10", "02:00:5e:10:30:0a", "server",
     "Windows Server 2022", "10.30.0.0/16", None),
    ("inventory:SYN-LAB-PC-014", "syn-lab-pc-014", "10.10.0.21", "02:00:5e:10:10:15",
     "workstation", "Windows 11", "10.10.0.0/16", "10.10.0.99"),
    ("inventory:SYN-LAB-PC-033", "syn-lab-pc-033", "10.10.0.33", None, "workstation",
     "Windows 11", "10.10.0.0/16", None),
    ("inventory:SYN-STAFF-LT-015", "syn-staff-lt-015", "10.20.0.15", None, "laptop",
     "Windows 11", "10.20.0.0/16", None),
    ("inventory:SYN-ADMIN-PC-003", "syn-admin-pc-003", "10.25.0.3", None, "workstation",
     "Windows 11", "10.25.0.0/16", None),
    ("inventory:SYN-PRINTER-B2", "syn-printer-b2", "10.20.0.32", None, "printer", None,
     "10.20.0.0/16", None),
    ("inventory:SYN-CORE-SW", "syn-core-sw", "10.90.0.2", None, "switch", None,
     "10.90.0.0/24", None),
    ("inventory:SYN-EDGE-RTR", "syn-edge-rtr", "10.90.0.1", None, "router", None,
     "10.90.0.0/24", None),
    ("inventory:SYN-BRANCH-FW", "syn-branch-fw", "10.90.0.3", None, "firewall", None,
     "10.90.0.0/24", None),
    ("inventory:WIN-LAB-01", "win-lab-01", "10.10.0.50", None, "workstation", "Windows 11",
     "10.10.0.0/16", None),
]  # fmt: skip
EXPORTERS = [  # id, address, protocol, domain, sampling
    ("lab-core-switch", "127.0.0.12", "NETFLOW_V9", 7, 100),
    ("lab-edge-router", "127.0.0.11", "IPFIX", 1, 0),
    ("lab-branch-firewall", "127.0.0.13", "IPFIX", 3, 1),
]
SERVICES = [(6, 443), (6, 80), (17, 53), (6, 445), (6, 22), (6, 3389), (17, 123), (6, 389)]


def university_flow_lines(now: datetime, count: int = 600, seed: int = 11) -> list[str]:
    """GoFlow2-format records of SYNTHETIC campus traffic over the last hour."""
    rng = random.Random(seed)
    lines = []
    clients = [f"10.10.{rng.randrange(0, 4)}.{rng.randrange(2, 250)}" for _ in range(60)]
    clients += [f"10.20.0.{rng.randrange(2, 250)}" for _ in range(20)]
    clients += [f"10.25.0.{rng.randrange(2, 60)}" for _ in range(8)]
    servers = ["10.30.0.5", "10.30.0.7", "10.30.0.10"]
    external = [f"198.51.100.{n}" for n in range(1, 40)] + [f"203.0.113.{n}" for n in range(1, 20)]
    for index in range(count):
        exporter_id, address, kind, domain, sampling = EXPORTERS[index % len(EXPORTERS)]
        proto, port = rng.choice(SERVICES)
        source = rng.choice(clients)
        destination = rng.choice(servers if port in (445, 3389, 389, 22) else servers + external)
        end = now - timedelta(seconds=rng.uniform(0, 3600))
        start = end - timedelta(seconds=rng.uniform(0, 120))
        packets = rng.randrange(1, 400)
        record: dict[str, Any] = {
            "type": kind, "time_received_ns": int(end.timestamp() * 1e9) + 5_000_000_000,
            "sequence_num": index, "sampling_rate": sampling, "sampler_address": address,
            "observation_domain_id": domain, "time_flow_start_ns": int(start.timestamp() * 1e9),
            "time_flow_end_ns": int(end.timestamp() * 1e9),
            "bytes": packets * rng.randrange(60, 1400), "packets": packets,
            "src_addr": source, "dst_addr": destination, "etype": 2048,
            "proto": proto, "src_port": rng.randrange(49152, 65535), "dst_port": port,
            "in_if": rng.randrange(1, 48), "out_if": rng.randrange(1, 48),
            "src_vlan": 110, "vlan_id": 110, "dst_vlan": 0, "tcp_flags": 27 if proto == 6 else 0,
            "icmp_type": 0, "icmp_code": 0,
        }  # fmt: skip
        if kind == "NETFLOW_V9":
            record["start_sysuptime_ms"] = record["end_sysuptime_ms"] = 1
        else:
            record["flow_start_abs"] = int(start.timestamp() * 1000)
            record["flow_end_abs"] = int(end.timestamp() * 1000)
        lines.append(json.dumps(record))
    return lines


def _records(payloads: list[dict[str, Any]]) -> list[KafkaRecord]:
    records = []
    for payload in payloads:
        payload["metadata"]["synthetic_test_data"] = True
        event = NormalizedSecurityEvent.model_validate(payload)
        records.append(KafkaRecord(topic_for(event.category), 0, 0, event_value(event),
                                   tuple(event_headers(event))))
    return records


def windows_fixture_payloads() -> list[dict[str, Any]]:
    from adis.collectors.gateway_client import Delivery, DeliveryResult
    from adis.demo import send_fixture_events

    payloads: list[dict[str, Any]] = []

    def capture(payload: dict[str, Any]) -> DeliveryResult:
        payloads.append(payload)
        return DeliveryResult(Delivery.DELIVERED, "seeded")

    fixtures = PROJECT_ROOT / "tests"
    if not (fixtures / "windows_eventlog" / "fixtures").is_dir():
        return []
    send_fixture_events(capture, fixtures)
    return [p for p in payloads if p["category"] != "network_flows"]


def seed_synthetic(settings: Settings, *, now: datetime | None = None) -> list[str]:
    now = (now or datetime.now(UTC)).replace(minute=0, second=0, microsecond=0)
    engine = create_db_engine(settings, DbRole.INGEST, pool_size=1)
    lines = ["SYNTHETIC development data (data_origin = 'synthetic'):"]
    try:
        with engine.begin() as connection:
            for name, cidr, kind, vlan in SEGMENTS:
                connection.execute(text(
                    "INSERT INTO adis.network_segments (name, subnet_cidr, segment_type, vlan_id, "
                    "description, data_origin) VALUES (:n, :c, :t, :v, 'SYNTHETIC seed data', "
                    "'synthetic') ON CONFLICT (name) DO NOTHING"
                ), {"n": name, "c": cidr, "t": kind, "v": vlan})  # fmt: skip
            for ident, host, ip, mac, kind, os_name, cidr, earlier in ASSETS:
                asset_id = connection.execute(text(
                    "INSERT INTO adis.network_assets (asset_identifier, hostname, ip_address, "
                    "mac_address, device_type, operating_system, asset_status, data_origin, "
                    "first_seen, last_seen, segment_id, metadata) VALUES (:i, :h, :ip, :mac, :t, "
                    ":os, 'active', 'synthetic', :first, :now, (SELECT id FROM "
                    "adis.network_segments WHERE subnet_cidr = CAST(:c AS cidr)), "
                    "'{\"note\": \"SYNTHETIC seed data\"}') ON CONFLICT (asset_identifier) "
                    "DO UPDATE SET last_seen = EXCLUDED.last_seen RETURNING id"
                ), {"i": ident, "h": host, "ip": ip, "mac": mac, "t": kind, "os": os_name,
                    "c": cidr, "first": now - timedelta(days=30),
                    "now": now}).scalar_one()  # fmt: skip
                for address, seen in ((earlier, now - timedelta(days=20)), (ip, now)):
                    if address:
                        connection.execute(text(
                            "INSERT INTO adis.asset_addresses (asset_id, ip_address, first_seen, "
                            "last_seen, observation_source) VALUES (:a, :ip, :seen, :seen, "
                            "'synthetic_seed') ON CONFLICT (asset_id, ip_address) DO NOTHING"
                        ), {"a": asset_id, "ip": address, "seen": seen})  # fmt: skip
        lines.append(f"  network_segments: {len(SEGMENTS)}, network_assets: {len(ASSETS)}")

        payloads = windows_fixture_payloads()
        exporters = {
            address: ExporterInfo(ident, "switch" if "switch" in ident else "router",
                                  "SYNTHETIC university", synthetic=True)
            for ident, address, *_ in EXPORTERS
        }  # fmt: skip
        for line in university_flow_lines(now):
            record = parse_line(line)
            payloads.append(normalize_flow(record, exporters[record.exporter_address]))
        result = BatchWriter(engine, segment_index=SegmentIndex(ttl_seconds=0)).write(
            _records(payloads), history=False
        )
        lines.append(f"  events: {result.count('stored')} stored, "
                     f"{result.count('duplicate')} already present "
                     f"({dict(result.stored_by_table) or 'nothing new'})")
        config = load_summary_config(PROJECT_ROOT / "config" / "flow_summary.toml")
        rows = summarize_range(engine, config, now - timedelta(hours=2), now + timedelta(minutes=1))
        lines.append(f"  flow_summaries: {store_rows(engine, rows)} rows (re)computed")
    finally:
        engine.dispose()
    return lines
