"""Measure write throughput, storage size and query plans on SYNTHETIC flows.

    python -m adis.db.benchmark --rows 100000

Runs in a temporary database (adis_bench_<random>) that is created, migrated and dropped; it
never touches adis_db. Numbers depend on this computer; they are inputs for capacity planning,
not guarantees.
"""

import argparse
import copy
import ipaddress
import json
import random
import sys
import time
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from sqlalchemy import text

from adis.common.config import Settings
from adis.common.schema import NormalizedSecurityEvent
from adis.db.bootstrap import create_database, drop_database
from adis.db.engine import DbRole, create_db_engine
from adis.db.writer import BatchWriter, KafkaRecord
from adis.kafka.records import event_headers, event_value

TEMPLATE = {
    "timestamp": "2026-10-10T14:36:58Z",
    "source": "network_flow_collector",
    "hostname": "bench-core-switch",
    "event_type": "network_flow",
    "category": "network_flows",
    "metadata": {
        "flow_source": "exporter", "exporter_id": "bench-core-switch",
        "exporter_address": "127.0.0.12", "exporter_type": "switch",
        "export_protocol": "netflow_v9", "observation_domain_id": 7, "export_sequence": 1,
        "sequence_unit": "packets", "ip_version": 4, "protocol_number": 6, "transport": "tcp",
        "packets": 10, "bytes": 4000, "sampling_interval": 100, "sampling_source": "exporter",
        "counts_are_sampled": True, "flow_times_reported": True, "source_port": 50000,
        "destination_port": 443, "tcp_flags": ["SYN", "ACK"], "tcp_flags_value": 18,
        "ingress_interface": 11, "egress_interface": 1, "vlan_id": 110,
        "direction_model": "unidirectional", "synthetic_test_data": True,
    },
}  # fmt: skip
QUERIES = {
    "latest 100 flows (24 h)": (
        "SELECT * FROM adis.network_flows WHERE event_timestamp >= :end - interval '24 hours' "
        "AND event_timestamp < :end ORDER BY event_timestamp DESC, id DESC LIMIT 100"
    ),
    "flows of one source IP (24 h)": (
        "SELECT count(*) FROM adis.network_flows WHERE source_ip = '10.10.3.7' "
        "AND event_timestamp >= :end - interval '24 hours' AND event_timestamp < :end"
    ),
    "traffic per /16 source subnet (24 h)": (
        "SELECT set_masklen(source_ip::cidr, 16) AS subnet, sum(bytes) FROM adis.network_flows "
        "WHERE event_timestamp >= :end - interval '24 hours' AND event_timestamp < :end "
        "GROUP BY 1 ORDER BY 2 DESC LIMIT 10"
    ),
    "top 10 source IPs by bytes (24 h)": (
        "SELECT source_ip, sum(bytes * coalesce(sampling_rate, 1)) AS est_bytes "
        "FROM adis.network_flows WHERE event_timestamp >= :end - interval '24 hours' "
        "AND event_timestamp < :end GROUP BY 1 ORDER BY 2 DESC LIMIT 10"
    ),
}


def make_records(count: int, end: datetime, seed: int = 7) -> list[KafkaRecord]:
    rng = random.Random(seed)
    records = []
    base = ipaddress.IPv4Address("10.10.0.0")
    for offset in range(count):
        payload = copy.deepcopy(TEMPLATE)
        moment = end - timedelta(seconds=rng.uniform(0, 7 * 86400))
        payload["timestamp"] = moment.isoformat().replace("+00:00", "Z")
        payload["event_uid"] = str(uuid.uuid4())
        payload["source_ip"] = str(base + rng.randrange(0, 4096))
        payload["destination_ip"] = f"198.51.100.{rng.randrange(1, 255)}"
        metadata = payload["metadata"]
        metadata["source_port"] = rng.randrange(1024, 65535)
        metadata["destination_port"] = rng.choice([443, 80, 53, 22, 445, 3389])
        metadata["packets"] = rng.randrange(1, 50)
        metadata["bytes"] = metadata["packets"] * rng.randrange(60, 1500)
        metadata["flow_start"] = metadata["flow_end"] = payload["timestamp"]
        event = NormalizedSecurityEvent.model_validate(payload)
        records.append(KafkaRecord("network_flows", 0, offset, event_value(event),
                                   tuple(event_headers(event))))
    return records


def run(settings: Settings, rows: int, batch: int) -> dict:
    name = f"adis_bench_{uuid.uuid4().hex[:10]}"
    create_database(settings, name)
    report: dict = {"rows": rows, "batch_size": batch, "database": name}
    try:
        engine = create_db_engine(settings, DbRole.INGEST, database=name, pool_size=1)
        migrator = create_db_engine(settings, DbRole.MIGRATOR, database=name, pool_size=1)
        end = datetime.now(UTC)
        records = make_records(rows, end)
        writer = BatchWriter(engine)
        started = time.perf_counter()
        for start in range(0, len(records), batch):
            writer.write(records[start:start + batch])
        elapsed = time.perf_counter() - started
        report["write_seconds"] = round(elapsed, 2)
        report["rows_per_second"] = round(rows / elapsed)
        with migrator.connect() as connection:
            connection.execute(text("ANALYZE adis.network_flows"))
            sizes = connection.execute(text(
                "SELECT sum(pg_table_size(inhrelid)), sum(pg_indexes_size(inhrelid)) "
                "FROM pg_inherits WHERE inhparent = 'adis.network_flows'::regclass"
            )).one()
            history = connection.execute(text(
                "SELECT pg_total_relation_size('adis.ingestion_history')"
            )).scalar()
            report["flow_table_bytes"] = int(sizes[0])
            report["flow_index_bytes"] = int(sizes[1])
            report["ingestion_history_bytes"] = int(history)
            report["bytes_per_flow_total"] = round(
                (int(sizes[0]) + int(sizes[1]) + int(history)) / rows
            )
            report["queries"] = {}
            for label, sql in QUERIES.items():
                plan = connection.execute(
                    text(f"EXPLAIN (ANALYZE, FORMAT JSON) {sql}"), {"end": end}
                ).scalar()
                top = plan[0]
                nodes = json.dumps(top["Plan"])
                report["queries"][label] = {
                    "execution_ms": round(top["Execution Time"], 2),
                    "uses_index": "Index" in nodes,
                    "partitions_scanned": nodes.count('"Relation Name"'),
                }
        engine.dispose()
        migrator.dispose()
    finally:
        drop_database(settings, name)
    return report


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="adis-db-benchmark", description=__doc__.splitlines()[0])
    parser.add_argument("--rows", type=int, default=100_000)
    parser.add_argument("--batch-size", type=int, default=500)
    args = parser.parse_args(argv)
    print(json.dumps(run(Settings(), args.rows, args.batch_size), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
