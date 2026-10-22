"""Database checks, partition maintenance and retention (adis-db check/partitions/retention).

Retention never runs by itself. ``retention report`` only reads. ``retention apply`` acts only on
policies that are enabled AND approved (approved_by/approved_at set, enforced by a CHECK
constraint) and removes rows older than retain_days: whole monthly partitions are dropped when
they are entirely older than the cutoff; remaining old rows are deleted in batches.
"""

from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import Connection, text

from adis.common.config import Settings
from adis.db.engine import DbRole, create_db_engine
from adis.db.models import PARTITIONED_TABLES

TIME_COLUMNS = {
    "network_flows": "event_timestamp",
    "system_events": "event_timestamp",
    "authentication_events": "event_timestamp",
    "user_activity_events": "event_timestamp",
    "collector_health": "observed_at",
    "flow_summaries": "window_end",
    "ingestion_history": "processing_timestamp",
    "processing_errors": "occurred_at",
}
REPORT_TABLES = (
    "network_segments", "network_assets", "asset_addresses", "network_exporters",
    "collection_sources", "network_flows", "system_events", "authentication_events",
    "user_activity_events", "flow_summaries", "collector_health", "ingestion_history",
    "processing_errors",
)  # fmt: skip
EVENT_TABLES = ("network_flows", "system_events", "authentication_events", "user_activity_events")
DELETE_BATCH = 10_000


def _partitions(connection: Connection, parent: str) -> list[tuple[str, date | None]]:
    """(partition name, first day of its month or None for the default partition)."""
    rows = connection.execute(
        text(
            "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
            "WHERE i.inhparent = to_regclass(:parent) ORDER BY c.relname"
        ),
        {"parent": f"adis.{parent}"},
    ).scalars()
    result = []
    for name in rows:
        suffix = name.rsplit("_p", 1)[-1]
        month = date(int(suffix[:4]), int(suffix[4:6]), 1) if suffix.isdigit() else None
        result.append((name, month))
    return result


def database_report(settings: Settings) -> tuple[list[str], bool]:
    lines: list[str] = []
    ok = True
    for role in (DbRole.MIGRATOR, DbRole.INGEST, DbRole.READONLY):
        engine = create_db_engine(settings, role, pool_size=1)
        try:
            with engine.connect() as connection:
                user = connection.execute(text("SELECT current_user")).scalar_one()
                read_only = connection.execute(text("SHOW default_transaction_read_only")).scalar()
                lines.append(f"[ OK ] login as {user} (read-only transactions: {read_only})")
        except Exception as exc:  # noqa: BLE001
            ok = False
            reason = type(getattr(exc, "orig", exc)).__name__
            lines.append(f"[FAIL] login as {role.value}: {reason}")
        finally:
            engine.dispose()
    if not ok:
        return lines, ok

    engine = create_db_engine(settings, DbRole.READONLY, pool_size=1)
    try:
        with engine.connect() as connection:
            version = connection.execute(text("SHOW server_version")).scalar_one()
            encoding = connection.execute(text("SHOW server_encoding")).scalar_one()
            timezone = connection.execute(text("SHOW timezone")).scalar_one()
            revision = connection.execute(
                text("SELECT version_num FROM adis.alembic_version")
            ).scalar_one_or_none()
            lines.append(f"[ OK ] PostgreSQL {version}, encoding {encoding}, timezone {timezone}")
            lines.append(f"[{' OK ' if revision else 'FAIL'}] migration revision: {revision}")
            ok &= revision is not None
            lines.append("tables (rows; event tables split by data_origin):")
            for table in REPORT_TABLES:
                count = connection.execute(text(f"SELECT count(*) FROM adis.{table}")).scalar_one()
                detail = ""
                if table in EVENT_TABLES and count:
                    origins = connection.execute(
                        text(
                            f"SELECT data_origin, count(*) FROM adis.{table} GROUP BY 1 ORDER BY 1"
                        )
                    ).all()
                    detail = " (" + ", ".join(f"{o} {n}" for o, n in origins) + ")"
                lines.append(f"  {table:<24} {count:>9}{detail}")
            this_month = date.today().replace(day=1)
            next_month = (this_month + timedelta(days=32)).replace(day=1)
            for parent in PARTITIONED_TABLES:
                months = {month for _, month in _partitions(connection, parent) if month}
                missing = [
                    m.strftime("%Y-%m") for m in (this_month, next_month) if m not in months
                ]
                state = "[WARN]" if missing else "[ OK ]"
                note = f"; missing {', '.join(missing)} (run adis-db partitions)" if missing else ""
                lines.append(f"{state} {parent}: {len(months)} monthly partitions + default{note}")
    finally:
        engine.dispose()
    return lines, ok


def ensure_partitions(settings: Settings, *, months: int = 3) -> dict[str, int]:
    engine = create_db_engine(settings, DbRole.MIGRATOR, pool_size=1)
    created: dict[str, int] = {}
    try:
        with engine.begin() as connection:
            for parent in PARTITIONED_TABLES:
                created[parent] = connection.execute(
                    text(
                        "SELECT adis.ensure_monthly_partitions(:parent, "
                        "(now() AT TIME ZONE 'UTC')::date, :months)"
                    ),
                    {"parent": parent, "months": months},
                ).scalar_one()
    finally:
        engine.dispose()
    return created


def _policies(connection: Connection) -> list[dict[str, Any]]:
    rows = connection.execute(
        text(
            "SELECT table_name, retain_days, enabled, approved_by, approved_at "
            "FROM adis.retention_policies ORDER BY table_name"
        )
    ).mappings()
    return [dict(row) for row in rows]


def _plan(connection: Connection, policy: dict[str, Any], now: datetime) -> dict[str, Any]:
    table = policy["table_name"]
    cutoff = now - timedelta(days=policy["retain_days"])
    column = TIME_COLUMNS[table]
    drop = []
    if table in PARTITIONED_TABLES:
        for name, month in _partitions(connection, table):
            if month is None:
                continue
            upper = datetime(month.year, month.month, 1, tzinfo=UTC) + timedelta(days=32)
            upper = upper.replace(day=1)
            if upper <= cutoff:
                drop.append(name)
    rows = connection.execute(
        text(f"SELECT count(*) FROM adis.{table} WHERE {column} < :cutoff"), {"cutoff": cutoff}
    ).scalar_one()
    return {"cutoff": cutoff, "drop_partitions": drop, "rows_older": rows}


def retention_report(settings: Settings, *, now: datetime | None = None) -> list[str]:
    now = now or datetime.now(UTC)
    engine = create_db_engine(settings, DbRole.READONLY, pool_size=1)
    lines = ["Retention report (nothing is deleted by this command):"]
    try:
        with engine.connect() as connection:
            for policy in _policies(connection):
                table = policy["table_name"]
                if policy["retain_days"] is None:
                    lines.append(f"  {table:<24} not configured: nothing would be removed")
                    continue
                plan = _plan(connection, policy, now)
                state = (
                    f"ENABLED, approved by {policy['approved_by']}"
                    if policy["enabled"]
                    else "disabled (would remove nothing)"
                )
                lines.append(
                    f"  {table:<24} keep {policy['retain_days']} days ({state}); older than "
                    f"{plan['cutoff']:%Y-%m-%d}: {plan['rows_older']} rows, whole partitions: "
                    f"{', '.join(plan['drop_partitions']) or 'none'}"
                )
    finally:
        engine.dispose()
    return lines


def apply_retention(settings: Settings, *, now: datetime | None = None) -> list[str]:
    now = now or datetime.now(UTC)
    engine = create_db_engine(settings, DbRole.MIGRATOR, pool_size=1)
    lines = []
    try:
        with engine.connect() as connection:
            with connection.begin():
                policies = [
                    p for p in _policies(connection) if p["enabled"] and p["approved_by"]
                ]
            if not policies:
                return ["No retention policy is enabled and approved: nothing was removed."]
            for policy in policies:
                table = policy["table_name"]
                with connection.begin():
                    plan = _plan(connection, policy, now)
                    for name in plan["drop_partitions"]:
                        connection.execute(text(f"DROP TABLE adis.{name}"))
                deleted = 0
                column = TIME_COLUMNS[table]
                while True:
                    with connection.begin():
                        # ctid is unique only within one partition: identify rows by
                        # (tableoid, ctid), or a delete would hit other partitions' rows.
                        batch = connection.execute(
                            text(
                                f"DELETE FROM adis.{table} WHERE (tableoid, ctid) IN "
                                f"(SELECT tableoid, ctid FROM adis.{table} "
                                f"WHERE {column} < :cutoff LIMIT {DELETE_BATCH})"
                            ),
                            {"cutoff": plan["cutoff"]},
                        ).rowcount
                    deleted += batch
                    if batch < DELETE_BATCH:
                        break
                lines.append(
                    f"{table}: dropped partitions {plan['drop_partitions'] or 'none'}, deleted "
                    f"{deleted} older rows (cutoff {plan['cutoff']:%Y-%m-%d})"
                )
    finally:
        engine.dispose()
    return lines
