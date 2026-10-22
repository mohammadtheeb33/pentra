"""Compute flow_summaries from stored network_flows (adis-db summarize).

Uses the same counting rules as adis-flow-summary (adis.flowsummary.aggregate): duplicates are
counted once, the same directional 5-tuple seen by several exporters in one window is counted
once (configured priority, then unsampled, then most bytes), sampled counts are kept as observed
and scaled only in the estimated_* columns. For every window and data origin it writes:

    scope network    all flows
    scope segment    flows whose source address is in that configured segment
    scope exporter   that exporter's own records (its view, nothing removed)

Rows are upserted, so re-running recomputes a window (e.g. after late flows arrived).
"""

import ipaddress
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import Engine, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from adis.common.config import Settings
from adis.db import models
from adis.db.engine import DbRole, create_db_engine
from adis.flowsummary.aggregate import SUMMARY_LABEL, Observation, SummaryEngine, Window
from adis.flowsummary.config import SummaryConfig, load_summary_config

FLOWS = models.NetworkFlow.__table__
EXPORTERS = models.NetworkExporter.__table__
SUMMARIES = models.FlowSummary.__table__


def _ns(moment: datetime) -> int:
    return int(moment.timestamp() * 1_000_000_000)


def load_observations(
    engine: Engine, start: datetime, end: datetime, *, time_basis: str
) -> list[tuple[str, int | None, Observation]]:
    """(data_origin, source segment, observation) for flows stored in [start, end)."""
    statement = (
        select(FLOWS, EXPORTERS.c.exporter_identifier)
        .join(EXPORTERS, EXPORTERS.c.id == FLOWS.c.exporter_id)
        .where(FLOWS.c.event_timestamp >= start, FLOWS.c.event_timestamp < end)
    )
    result = []
    with engine.connect() as connection:
        for row in connection.execute(statement).mappings():
            moment = row["flow_end"] if time_basis == "flow_end" and row["flow_end"] else None
            moment = moment or row["event_timestamp"]
            observation = Observation(
                uid=str(row["event_uid"]),
                exporter=row["exporter_identifier"],
                time_ns=_ns(moment),
                src=ipaddress.ip_address(str(row["source_ip"])),
                dst=ipaddress.ip_address(str(row["destination_ip"])),
                protocol=row["protocol"],
                src_port=row["source_port"],
                dst_port=row["destination_port"],
                packets=row["packets"],
                bytes=row["bytes"],
                rev_packets=row["reverse_packets"] or 0,
                rev_bytes=row["reverse_bytes"] or 0,
                bidirectional=row["direction_model"] == "bidirectional",
                sampling_interval=row["sampling_rate"],
                vlan=row["vlan_id"],
            )
            result.append((row["data_origin"], row["source_segment_id"], observation))
    return result


def _row(
    summary: dict[str, Any], *, scope: str, origin: str, segment_id: int | None,
    exporter_id: int | None, complete: bool,
) -> dict[str, Any]:  # fmt: skip
    overview = summary["overview"]
    counting = summary["counting"]
    return {
        "window_start": datetime.fromisoformat(summary["window"]["start"].replace("Z", "+00:00")),
        "window_end": datetime.fromisoformat(summary["window"]["end"].replace("Z", "+00:00")),
        "aggregation_interval": summary["window"]["seconds"],
        "scope": scope,
        "segment_id": segment_id,
        "exporter_id": exporter_id,
        "data_origin": origin,
        "flow_count": overview["flows"],
        "packet_count": overview["packets_observed"],
        "byte_count": overview["bytes_observed"],
        "estimated_packet_count": overview["packets_estimated"],
        "estimated_byte_count": overview["bytes_estimated"],
        "unique_source_count": overview["unique_source_ips"],
        "unique_destination_count": overview["unique_destination_ips"],
        "protocol_statistics": overview["by_protocol"],
        "aggregation_metadata": {
            "label": SUMMARY_LABEL,
            "time_basis": summary["window"]["time_basis"],
            "window_complete": complete,
            "data": summary["data"],
            "sampling": {
                key: counting[key]
                for key in ("unsampled_records", "sampled_records", "unknown_sampling_records")
            },
            "bidirectional_records": counting["bidirectional_records"],
            "exporters_reporting": summary["coverage"]["exporters_reporting"],
        },
    }


def compute_rows(
    observations: list[tuple[str, int | None, Observation]],
    config: SummaryConfig,
    exporter_ids: dict[str, int],
    *,
    now: datetime,
) -> list[dict[str, Any]]:
    lateness = timedelta(seconds=config.allowed_lateness_seconds)
    rows = []
    engine = SummaryEngine(config)
    single = SummaryEngine(config.model_copy(update={"dedup_across_exporters": False}))
    for size in config.window_seconds:
        width = size * 1_000_000_000
        groups: dict[tuple[str, int], list[tuple[int | None, Observation]]] = defaultdict(list)
        for origin, segment, observation in observations:
            groups[(origin, observation.time_ns // width * width)].append((segment, observation))
        for (origin, start), members in sorted(groups.items()):
            end = datetime.fromtimestamp((start + width) / 1e9, UTC)
            complete = end <= now - lateness

            def window(items: list[Observation], start: int = start, size: int = size) -> Window:
                built = Window(size, start)
                for item in items:
                    built.add(item)
                return built

            everything = [observation for _, observation in members]
            rows.append(_row(engine.summarize(window(everything)), scope="network",
                             origin=origin, segment_id=None, exporter_id=None, complete=complete))
            by_segment: dict[int, list[Observation]] = defaultdict(list)
            by_exporter: dict[str, list[Observation]] = defaultdict(list)
            for segment, observation in members:
                if segment is not None:
                    by_segment[segment].append(observation)
                by_exporter[observation.exporter].append(observation)
            for segment, items in sorted(by_segment.items()):
                rows.append(_row(engine.summarize(window(items)), scope="segment", origin=origin,
                                 segment_id=segment, exporter_id=None, complete=complete))
            for exporter, items in sorted(by_exporter.items()):
                if exporter not in exporter_ids:
                    continue
                rows.append(_row(single.summarize(window(items)), scope="exporter", origin=origin,
                                 segment_id=None, exporter_id=exporter_ids[exporter],
                                 complete=complete))
    return rows


def store_rows(engine: Engine, rows: list[dict[str, Any]]) -> int:
    if not rows:
        return 0
    statement = pg_insert(SUMMARIES).values(rows)
    updated = {
        column: statement.excluded[column]
        for column in (
            "window_end", "flow_count", "packet_count", "byte_count", "estimated_packet_count",
            "estimated_byte_count", "unique_source_count", "unique_destination_count",
            "protocol_statistics", "aggregation_metadata",
        )
    }  # fmt: skip
    updated["calculated_at"] = datetime.now(UTC)
    statement = statement.on_conflict_do_update(constraint="uq_flow_summaries_window", set_=updated)
    with engine.begin() as connection:
        connection.execute(statement)
    return len(rows)


def summarize_range(
    engine: Engine, config: SummaryConfig, start: datetime, end: datetime, *,
    now: datetime | None = None,
) -> list[dict[str, Any]]:  # fmt: skip
    # Align to the largest window so every window in the range is computed from all its flows.
    largest = max(config.window_seconds)
    aligned = datetime.fromtimestamp(int(start.timestamp()) // largest * largest, UTC)
    observations = load_observations(engine, aligned, end, time_basis=config.time_basis)
    with engine.connect() as connection:
        exporter_ids = {
            identifier: exporter_id
            for exporter_id, identifier in connection.execute(
                select(EXPORTERS.c.id, EXPORTERS.c.exporter_identifier)
                .order_by(EXPORTERS.c.id)
            )
        }
    return compute_rows(observations, config, exporter_ids, now=now or datetime.now(UTC))


def summarize_recent(settings: Settings, *, hours: float, config_path: Path | None) -> list[str]:
    config = load_summary_config(config_path if config_path and config_path.is_file() else None)
    engine = create_db_engine(settings, DbRole.INGEST, pool_size=1)
    try:
        end = datetime.now(UTC)
        rows = summarize_range(engine, config, end - timedelta(hours=hours), end)
        stored = store_rows(engine, rows)
    finally:
        engine.dispose()
    by_scope: dict[str, int] = defaultdict(int)
    for row in rows:
        by_scope[f"{row['scope']}/{row['data_origin']}/{row['aggregation_interval']}s"] += 1
    return [f"{stored} flow_summaries rows written for the last {hours:g} h:"] + [
        f"  {key}: {count}" for key, count in sorted(by_scope.items())
    ]
