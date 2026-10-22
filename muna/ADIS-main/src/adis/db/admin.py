"""adis-db: administration of the ADIS PostgreSQL database.

    adis-db upgrade              apply Alembic migrations (as adis_migrator)
    adis-db current              show the migration revision
    adis-db check                connection, roles, tables, partitions, row counts
    adis-db partitions           create monthly partitions ahead (as adis_migrator)
    adis-db retention report     what the retention policies would remove (deletes nothing)
    adis-db retention apply      remove data older than ENABLED and APPROVED policies
    adis-db summarize            compute flow_summaries for recent windows
    adis-db seed-synthetic       load clearly labelled SYNTHETIC development data
    adis-db backup               pg_dump of adis_db (custom format) + SHA-256
    adis-db restore-test         restore a backup into a temporary database and verify it
"""

import argparse
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from adis.common.config import Settings
from adis.common.log import configure_logging

logger = logging.getLogger("adis.db.admin")
PROJECT_ROOT = Path(__file__).resolve().parents[3]


def alembic_config():  # noqa: ANN201
    from alembic.config import Config

    config = Config(str(PROJECT_ROOT / "alembic.ini"))
    config.set_main_option("script_location", "adis.db:migrations")
    return config


def cmd_upgrade(args: argparse.Namespace, settings: Settings) -> int:
    from alembic import command

    command.upgrade(alembic_config(), args.revision)
    return cmd_current(args, settings)


def cmd_current(args: argparse.Namespace, settings: Settings) -> int:
    from sqlalchemy import text

    from adis.db.engine import DbRole, create_db_engine

    engine = create_db_engine(settings, DbRole.MIGRATOR, pool_size=1)
    try:
        with engine.connect() as connection:
            revision = connection.execute(
                text("SELECT version_num FROM adis.alembic_version")
            ).scalar_one_or_none()
    finally:
        engine.dispose()
    print(f"Database {settings.db_name} at {settings.db_host}:{settings.db_port}: "
          f"migration revision {revision or 'none'}.")
    return 0


def cmd_check(args: argparse.Namespace, settings: Settings) -> int:
    from adis.db.maintenance import database_report

    lines, ok = database_report(settings)
    for line in lines:
        print(line)
    return 0 if ok else 1


def cmd_partitions(args: argparse.Namespace, settings: Settings) -> int:
    from adis.db.maintenance import ensure_partitions

    for table, created in ensure_partitions(settings, months=args.months).items():
        print(f"{table}: {created} new monthly partition(s)")
    return 0


def cmd_retention(args: argparse.Namespace, settings: Settings) -> int:
    from adis.db.maintenance import apply_retention, retention_report

    if args.action == "report":
        for line in retention_report(settings):
            print(line)
        return 0
    if not args.confirm:
        print("Refusing to delete: add --confirm after reviewing 'adis-db retention report'.")
        return 2
    for line in apply_retention(settings):
        print(line)
    return 0


def cmd_summarize(args: argparse.Namespace, settings: Settings) -> int:
    from adis.db.summaries import summarize_recent

    for line in summarize_recent(settings, hours=args.hours, config_path=args.config):
        print(line)
    return 0


def cmd_seed(args: argparse.Namespace, settings: Settings) -> int:
    from adis.db.seed import seed_synthetic

    if settings.environment == "production":
        print("Refusing: synthetic data is never loaded when ADIS_ENVIRONMENT=production.")
        return 2
    if not args.yes:
        print("This loads SYNTHETIC development data (labelled data_origin='synthetic') into "
              f"{settings.db_name}. Re-run with --yes to confirm.")
        return 2
    for line in seed_synthetic(settings):
        print(line)
    return 0


def cmd_backup(args: argparse.Namespace, settings: Settings) -> int:
    from adis.db.backup import backup

    for line in backup(settings, output_dir=args.output_dir):
        print(line)
    return 0


def cmd_restore_test(args: argparse.Namespace, settings: Settings) -> int:
    from adis.db.backup import restore_test

    lines, ok = restore_test(settings, args.dump, keep=args.keep)
    for line in lines:
        print(line)
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="adis-db", description=__doc__.splitlines()[0])
    parser.add_argument("--log-level", default="warning",
                        choices=["debug", "info", "warning", "error"])
    sub = parser.add_subparsers(dest="command", required=True)

    upgrade = sub.add_parser("upgrade", help="Apply migrations.")
    upgrade.add_argument("revision", nargs="?", default="head")
    upgrade.set_defaults(func=cmd_upgrade)
    sub.add_parser("current", help="Show the migration revision.").set_defaults(func=cmd_current)
    sub.add_parser("check", help="Verify the database.").set_defaults(func=cmd_check)

    partitions = sub.add_parser("partitions", help="Create monthly partitions ahead.")
    partitions.add_argument("--months", type=int, default=3)
    partitions.set_defaults(func=cmd_partitions)

    retention = sub.add_parser("retention", help="Report or apply retention policies.")
    retention.add_argument("action", choices=["report", "apply"])
    retention.add_argument("--confirm", action="store_true")
    retention.set_defaults(func=cmd_retention)

    summarize = sub.add_parser("summarize", help="Compute flow_summaries.")
    summarize.add_argument("--hours", type=float, default=1.0, help="Look back this far.")
    summarize.add_argument(
        "--config", type=Path, default=PROJECT_ROOT / "config" / "flow_summary.toml"
    )
    summarize.set_defaults(func=cmd_summarize)

    seed = sub.add_parser("seed-synthetic", help="Load SYNTHETIC development data.")
    seed.add_argument("--yes", action="store_true")
    seed.set_defaults(func=cmd_seed)

    backup = sub.add_parser("backup", help="pg_dump adis_db.")
    backup.add_argument("--output-dir", type=Path, default=PROJECT_ROOT / ".adis" / "backups")
    backup.set_defaults(func=cmd_backup)

    restore = sub.add_parser("restore-test", help="Verify a backup in a temporary database.")
    restore.add_argument("dump", type=Path)
    restore.add_argument("--keep", action="store_true", help="Keep the temporary database.")
    restore.set_defaults(func=cmd_restore_test)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(args.log_level)
    from adis.db.engine import DatabaseNotConfigured

    try:
        return args.func(args, Settings())
    except DatabaseNotConfigured as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
