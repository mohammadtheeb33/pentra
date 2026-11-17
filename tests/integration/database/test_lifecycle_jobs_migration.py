"""Migration ``c4a8e2f61d97``: the control-plane kinds of the detection lifecycle (Step 2.12)."""

import asyncio
from uuid import uuid4

import pytest
from alembic import command
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from packages.database import Database
from tests.integration.database.conftest import alembic_config

pytestmark = pytest.mark.integration
INSERT = text(
    "INSERT INTO adis.control_jobs (id, kind, params, requested_by, reason) "
    "VALUES (:id, :kind, '{}'::jsonb, 'admin', 'integration test of the job kinds')"
)


async def test_lifecycle_kinds_are_accepted_and_others_refused(
    migrated_database: Database,
) -> None:
    async with migrated_database.transaction() as session:
        await session.execute(INSERT, {"id": uuid4(), "kind": "evaluate_detection_gates"})
    with pytest.raises(DBAPIError, match="ck_control_jobs_kind"):
        async with migrated_database.transaction() as session:
            await session.execute(INSERT, {"id": uuid4(), "kind": "promote_everything"})


async def test_downgrade_keeps_job_history(migrated_database: Database) -> None:
    config = alembic_config()
    async with migrated_database.transaction() as session:
        await session.execute(INSERT, {"id": uuid4(), "kind": "monitor_detection"})
    with pytest.raises(Exception, match="lifecycle jobs exist"):
        await asyncio.to_thread(command.downgrade, config, "9e1c5a7b3d20")
    async with migrated_database.transaction() as session:
        await session.execute(text("TRUNCATE adis.control_jobs"))
    await asyncio.to_thread(command.downgrade, config, "9e1c5a7b3d20")
    with pytest.raises(DBAPIError, match="ck_control_jobs_kind"):
        async with migrated_database.transaction() as session:
            await session.execute(INSERT, {"id": uuid4(), "kind": "monitor_detection"})
    await asyncio.to_thread(command.upgrade, config, "head")
    async with migrated_database.transaction() as session:
        await session.execute(INSERT, {"id": uuid4(), "kind": "monitor_detection"})


async def test_a_read_only_transaction_refuses_writes(migrated_database: Database) -> None:
    async with migrated_database.read_only() as session:
        assert (await session.execute(text("SHOW transaction_read_only"))).scalar_one() == "on"
    with pytest.raises(DBAPIError, match="read-only"):
        async with migrated_database.read_only() as session:
            await session.execute(INSERT, {"id": uuid4(), "kind": "monitor_detection"})
