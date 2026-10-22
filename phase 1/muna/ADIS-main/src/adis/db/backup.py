"""Backups of adis_db with pg_dump, and restore verification in a temporary database.

    adis-db backup                       -> .adis/backups/adis_db-<UTC time>.dump (+ .sha256)
    adis-db restore-test <file.dump>     -> restore into adis_restore_test_<time>, compare, drop

The dump covers the "adis" schema (tables, partitions, data, functions, grants) in PostgreSQL's
custom format (compressed, restorable selectively). Passwords are passed to pg_dump/pg_restore
only through the child process environment (PGPASSWORD), never on a command line or in a file.
Restore tests never write into adis_db: they create a separate temporary database.
A backup contains every stored event: keep it as protected as the database itself.
"""

import hashlib
import os
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import text

from adis.common.config import Settings
from adis.db.bootstrap import create_empty_database, drop_database
from adis.db.engine import DbRole, create_db_engine
from adis.db.maintenance import REPORT_TABLES

PROJECT_ROOT = Path(__file__).resolve().parents[3]
NATIVE_BIN = PROJECT_ROOT / ".adis" / "postgres" / "pgsql" / "bin"


def tool(name: str) -> str:
    """pg_dump / pg_restore: ADIS_PG_BIN, the native setup in .adis, or PATH."""
    for folder in filter(None, [os.environ.get("ADIS_PG_BIN"), str(NATIVE_BIN)]):
        for candidate in (Path(folder) / f"{name}.exe", Path(folder) / name):
            if candidate.is_file():
                return str(candidate)
    found = shutil.which(name)
    if not found:
        raise FileNotFoundError(f"{name} not found (set ADIS_PG_BIN to PostgreSQL's bin folder)")
    return found


def _environment(settings: Settings) -> dict[str, str]:
    secret = settings.db_migrator_password
    if secret is None:
        raise RuntimeError("ADIS_DB_MIGRATOR_PASSWORD is not set")
    env = dict(os.environ)
    env.update(PGPASSWORD=secret.get_secret_value(), PGSSLMODE=settings.db_sslmode,
               PGCONNECT_TIMEOUT=str(settings.db_connect_timeout_seconds), PGTZ="UTC")
    return env


def _connection_args(settings: Settings, database: str) -> list[str]:
    return ["-h", settings.db_host, "-p", str(settings.db_port),
            "-U", settings.db_migrator_user, "-d", database, "--no-password"]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def backup(settings: Settings, *, output_dir: Path) -> list[str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    target = output_dir / f"{settings.db_name}-{stamp}.dump"
    started = time.monotonic()
    subprocess.run(
        [tool("pg_dump"), *_connection_args(settings, settings.db_name),
         "--format=custom", "--compress=6", "--schema=adis", f"--file={target}"],
        env=_environment(settings), check=True, capture_output=True, text=True,
    )  # fmt: skip
    elapsed = time.monotonic() - started
    checksum = sha256(target)
    target.with_suffix(".dump.sha256").write_text(f"{checksum}  {target.name}\n", encoding="ascii")
    listing = subprocess.run(
        [tool("pg_restore"), "--list", str(target)], check=True, capture_output=True, text=True
    ).stdout
    entries = [line for line in listing.splitlines() if line and not line.startswith(";")]
    return [
        f"Backup written: {target}",
        f"  size {target.stat().st_size} bytes, {elapsed:.1f} s, SHA-256 {checksum}",
        f"  archive readable: {len(entries)} entries "
        f"({sum(' TABLE DATA ' in e for e in entries)} with table data)",
        "Keep it as protected as the database: it contains every stored event.",
    ]


def _snapshot(engine) -> dict[str, object]:  # noqa: ANN001
    with engine.connect() as connection:
        counts = {
            table: connection.execute(text(f"SELECT count(*) FROM adis.{table}")).scalar_one()
            for table in REPORT_TABLES
        }
        revision = connection.execute(
            text("SELECT version_num FROM adis.alembic_version")
        ).scalar_one_or_none()
        partitions = connection.execute(text(
            "SELECT count(*) FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'adis' AND c.relkind IN ('r', 'p')"
        )).scalar_one()  # fmt: skip
        not_valid = connection.execute(text(
            "SELECT count(*) FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace "
            "WHERE n.nspname = 'adis' AND NOT c.convalidated"
        )).scalar_one()  # fmt: skip
    return {"counts": counts, "revision": revision, "partitions": partitions,
            "constraints_not_validated": not_valid}  # fmt: skip


def restore_test(settings: Settings, dump: Path, *, keep: bool = False) -> tuple[list[str], bool]:
    lines: list[str] = []
    checksum_file = dump.with_suffix(".dump.sha256")
    if checksum_file.is_file():
        expected = checksum_file.read_text(encoding="ascii").split()[0]
        actual = sha256(dump)
        if actual != expected:
            return [f"[FAIL] SHA-256 mismatch for {dump.name}: the backup is damaged."], False
        lines.append(f"[ OK ] SHA-256 matches {checksum_file.name}")
    name = f"adis_restore_test_{datetime.now(UTC).strftime('%Y%m%d%H%M%S')}"
    create_empty_database(settings, name)
    ok = True
    try:
        started = time.monotonic()
        result = subprocess.run(
            [tool("pg_restore"), *_connection_args(settings, name), "--exit-on-error",
             "--no-owner", "--role", settings.db_migrator_user, str(dump)],
            env=_environment(settings), capture_output=True, text=True,
        )  # fmt: skip
        if result.returncode != 0:
            reason = result.stderr.strip()[:300]
            lines.append(f"[FAIL] pg_restore exit {result.returncode}: {reason}")
            return lines, False
        lines.append(f"[ OK ] restored into temporary database {name} "
                     f"in {time.monotonic() - started:.1f} s")
        restored_engine = create_db_engine(settings, DbRole.MIGRATOR, database=name, pool_size=1)
        live_engine = create_db_engine(settings, DbRole.READONLY, pool_size=1)
        try:
            restored, live = _snapshot(restored_engine), _snapshot(live_engine)
        finally:
            restored_engine.dispose()
            live_engine.dispose()
        same_revision = restored["revision"] == live["revision"]
        lines.append(f"[{' OK ' if same_revision else 'FAIL'}] migration revision "
                     f"{restored['revision']} (live: {live['revision']})")
        ok &= same_revision
        same_partitions = restored["partitions"] == live["partitions"]
        lines.append(f"[{' OK ' if same_partitions else 'WARN'}] partitions: "
                     f"{restored['partitions']} (live: {live['partitions']})")
        valid = restored["constraints_not_validated"] == 0
        lines.append(f"[{' OK ' if valid else 'FAIL'}] all constraints validated after restore")
        ok &= valid
        lines.append("table rows (restored / live now; live may have grown since the backup):")
        for table in REPORT_TABLES:
            restored_count = restored["counts"][table]
            live_count = live["counts"][table]
            fine = restored_count <= live_count
            ok &= fine
            lines.append(f"  [{' OK ' if fine else 'FAIL'}] {table:<24} {restored_count:>9} / "
                         f"{live_count}")
    finally:
        if keep:
            lines.append(f"Temporary database kept: {name} (drop it when done).")
        else:
            drop_database(settings, name)
            lines.append(f"Temporary database {name} dropped; adis_db was not modified.")
    return lines, ok
