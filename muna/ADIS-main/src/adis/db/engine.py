"""Database connections, one least-privilege role per purpose.

    migrator   Alembic migrations, partition and retention maintenance (owns the schema)
    ingest     the Kafka-to-PostgreSQL consumer (insert/update, no delete, no DDL)
    readonly   the query API and reports (read-only transactions, short statement timeout)
    superuser  only for restore verification into a temporary database

Credentials come from Settings (ADIS_DB_* environment variables or .env). Every session runs in
UTC; SQL parameters are never included in logged errors.
"""

from collections.abc import Iterator
from contextlib import contextmanager
from enum import StrEnum

from sqlalchemy import URL, Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from adis.common.config import Settings


class DbRole(StrEnum):
    MIGRATOR = "migrator"
    INGEST = "ingest"
    READONLY = "readonly"
    SUPERUSER = "superuser"


class DatabaseNotConfigured(RuntimeError):
    """The password for a database role is not set."""


def _credentials(settings: Settings, role: DbRole) -> tuple[str, str]:
    user, secret = {
        DbRole.MIGRATOR: (settings.db_migrator_user, settings.db_migrator_password),
        DbRole.INGEST: (settings.db_ingest_user, settings.db_ingest_password),
        DbRole.READONLY: (settings.db_readonly_user, settings.db_readonly_password),
        DbRole.SUPERUSER: (settings.db_superuser, settings.db_superuser_password),
    }[role]
    if secret is None or not secret.get_secret_value():
        raise DatabaseNotConfigured(
            f"ADIS_DB_{role.value.upper()}_PASSWORD is not set (environment or .env); see "
            ".env.example and deploy/postgres/new-dev-secrets.ps1."
        )
    return user, secret.get_secret_value()


def database_url(settings: Settings, role: DbRole, *, database: str | None = None) -> URL:
    user, password = _credentials(settings, role)
    return URL.create(
        "postgresql+psycopg",
        username=user,
        password=password,
        host=settings.db_host,
        port=settings.db_port,
        database=database or settings.db_name,
        query={
            "sslmode": settings.db_sslmode,
            "connect_timeout": str(settings.db_connect_timeout_seconds),
            "application_name": f"adis-{role.value}",
        },
    )


def create_db_engine(
    settings: Settings,
    role: DbRole,
    *,
    database: str | None = None,
    statement_timeout_ms: int | None = None,
    pool_size: int | None = None,
    search_path: str | None = None,
) -> Engine:
    """A pooled engine for ``role``. Connections are checked before use (pool_pre_ping)."""
    options = "-c timezone=UTC"
    if statement_timeout_ms:
        options += f" -c statement_timeout={int(statement_timeout_ms)}"
    if search_path:
        options += f" -c search_path={search_path}"
    return create_engine(
        database_url(settings, role, database=database),
        pool_size=pool_size or settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        pool_timeout=settings.db_pool_timeout_seconds,
        pool_pre_ping=True,
        pool_recycle=1800,
        hide_parameters=True,
        connect_args={"options": options},
    )


def session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(engine, expire_on_commit=False)


@contextmanager
def transaction(factory: sessionmaker[Session]) -> Iterator[Session]:
    """One unit of work: commit on success, roll back on any error."""
    with factory() as session, session.begin():
        yield session
