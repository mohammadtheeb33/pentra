"""Prepare an additional ADIS database (tests, restore checks) with the same grants as adis_db.

The roles themselves are created once per server by deploy/postgres/sql/roles.sql; this module
repeats only its per-database part (schema, grants, default privileges) for a database created
by the superuser. It never touches adis_db.
"""

from alembic import command
from sqlalchemy import Engine, text

from adis.common.config import Settings
from adis.db.engine import DbRole, create_db_engine


def database_statements(name: str) -> list[str]:
    return [
        f'REVOKE ALL ON DATABASE "{name}" FROM PUBLIC',
        f'GRANT CONNECT ON DATABASE "{name}" TO adis_ingest, adis_readonly',
        f'ALTER ROLE adis_readonly IN DATABASE "{name}" SET default_transaction_read_only = on',
        f'ALTER ROLE adis_readonly IN DATABASE "{name}" SET statement_timeout = \'15s\'',
        f'ALTER ROLE adis_ingest IN DATABASE "{name}" SET statement_timeout = \'60s\'',
        "REVOKE ALL ON SCHEMA public FROM PUBLIC",
        "CREATE SCHEMA adis AUTHORIZATION adis_migrator",
        "REVOKE ALL ON SCHEMA adis FROM PUBLIC",
        "GRANT USAGE ON SCHEMA adis TO adis_ingest, adis_readonly",
        "ALTER DEFAULT PRIVILEGES FOR ROLE adis_migrator IN SCHEMA adis "
        "GRANT SELECT ON TABLES TO adis_readonly",
        "ALTER DEFAULT PRIVILEGES FOR ROLE adis_migrator IN SCHEMA adis "
        "GRANT SELECT, INSERT, UPDATE ON TABLES TO adis_ingest",
        "ALTER DEFAULT PRIVILEGES FOR ROLE adis_migrator IN SCHEMA adis "
        "GRANT USAGE, SELECT ON SEQUENCES TO adis_ingest",
        "ALTER DEFAULT PRIVILEGES FOR ROLE adis_migrator IN SCHEMA adis "
        "GRANT SELECT ON SEQUENCES TO adis_readonly",
    ]


def server_engine(settings: Settings, database: str = "postgres") -> Engine:
    return create_db_engine(
        settings, DbRole.SUPERUSER, database=database, pool_size=1
    ).execution_options(isolation_level="AUTOCOMMIT")


def create_database(settings: Settings, name: str, *, migrate: bool = True) -> None:
    """Create ``name`` (owned by adis_migrator), grant like adis_db, optionally migrate it."""
    if not name.startswith("adis_") or name == settings.db_name:
        raise ValueError("only additional adis_* databases are created here")
    admin = server_engine(settings)
    try:
        with admin.connect() as connection:
            connection.execute(
                text(f'CREATE DATABASE "{name}" OWNER adis_migrator ENCODING \'UTF8\' '
                     "TEMPLATE template0")
            )
    finally:
        admin.dispose()
    inside = server_engine(settings, name)
    try:
        with inside.connect() as connection:
            for statement in database_statements(name):
                connection.execute(text(statement))
    finally:
        inside.dispose()
    if migrate:
        migrate_database(settings, name)


def create_empty_database(settings: Settings, name: str) -> None:
    """An empty database owned by adis_migrator (target for pg_restore)."""
    if not name.startswith("adis_") or name == settings.db_name:
        raise ValueError("only additional adis_* databases are created here")
    admin = server_engine(settings)
    try:
        with admin.connect() as connection:
            connection.execute(
                text(f'CREATE DATABASE "{name}" OWNER adis_migrator ENCODING \'UTF8\' '
                     "TEMPLATE template0")
            )
    finally:
        admin.dispose()


def migrate_database(settings: Settings, name: str, revision: str = "head") -> None:
    from adis.db.admin import alembic_config

    engine = create_db_engine(
        settings, DbRole.MIGRATOR, database=name, pool_size=1, search_path="public"
    )
    try:
        with engine.begin() as connection:
            config = alembic_config()
            config.attributes["connection"] = connection
            command.upgrade(config, revision)
    finally:
        engine.dispose()


def drop_database(settings: Settings, name: str) -> None:
    """Drop an additional database created by this module (never adis_db)."""
    if not name.startswith("adis_") or name == settings.db_name:
        raise ValueError(f"refusing to drop {name}")
    admin = server_engine(settings)
    try:
        with admin.connect() as connection:
            connection.execute(text(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)'))
    finally:
        admin.dispose()
