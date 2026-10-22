"""Alembic environment for the ADIS database.

Migrations always run as adis_migrator (credentials from ADIS_DB_MIGRATOR_PASSWORD / .env),
never with a URL written in alembic.ini. Tests and tools may pass an open connection in
``config.attributes["connection"]``. The version table lives in the "adis" schema.
"""

from alembic import context

from adis.common.config import Settings
from adis.db.engine import DbRole, create_db_engine
from adis.db.models import SCHEMA, Base

target_metadata = Base.metadata


def include_name(name, type_, parent_names):  # noqa: ANN001
    return type_ != "schema" or name == SCHEMA  # compare the "adis" schema only


def include_object(obj, name, type_, reflected, compare_to):  # noqa: ANN001
    # Monthly and default partitions are created by adis.ensure_monthly_partitions(), not by
    # the models, so autogenerate must not try to drop them.
    if type_ == "table" and reflected and compare_to is None:
        return False
    return True


def _configure(connection) -> None:  # noqa: ANN001
    # Migrations name the "adis" schema explicitly and run with search_path=public (set when
    # the engine connects): reflected foreign keys then keep their schema, so autogenerate
    # compares like with like, and an unqualified CREATE fails (no CREATE right on "public")
    # instead of creating an object in the wrong place.
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        version_table_schema=SCHEMA,
        include_schemas=True,
        include_name=include_name,
        include_object=include_object,
        compare_type=True,
        transaction_per_migration=True,
    )


def run_migrations_offline() -> None:
    from adis.db.engine import database_url

    url = database_url(Settings(), DbRole.MIGRATOR)
    context.configure(
        url=url.render_as_string(hide_password=True),
        target_metadata=target_metadata,
        version_table_schema=SCHEMA,
        literal_binds=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connection = context.config.attributes.get("connection")
    if connection is not None:
        _configure(connection)
        with context.begin_transaction():
            context.run_migrations()
        return
    engine = create_db_engine(Settings(), DbRole.MIGRATOR, pool_size=1, search_path="public")
    try:
        with engine.connect() as connection:
            _configure(connection)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
