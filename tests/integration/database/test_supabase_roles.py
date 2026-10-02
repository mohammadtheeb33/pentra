"""Supabase fidelity: the Data API roles can never reach the ``adis`` schema.

Supabase serves its Data API as the ``anon`` and ``authenticated`` roles. They exist only
on Supabase (a project, ``supabase start`` or the ``supabase/postgres`` image), so on
plain PostgreSQL these tests are skipped, unless ``TEST_DATABASE_IS_SUPABASE=1`` says
the database must be Supabase, which turns a missing role into a failure.
"""

import os
from typing import Final

import pytest
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError

from packages.database import Database
from packages.database.repositories import SecurityEventRepository
from packages.events.canonical import parse_canonical_event
from tests.unit.events.canonical.samples import system

pytestmark = pytest.mark.integration

API_ROLES: Final = ("anon", "authenticated")
TABLES: Final = (
    "adis.security_events",
    "adis.agents",
    "adis.feature_vectors",
    "adis.model_versions",
    "adis.model_version_events",
    "adis.anomaly_results",
    "adis.threats",
    "adis.threat_events",
    "adis.cluster_runs",
    "adis.clusters",
    "adis.cluster_members",
    "adis.threat_anomalies",
    "adis.policy_decisions",
    "adis.cluster_noise",
    "adis.detection_calibrations",
    "adis.event_labels",
    "adis.execution_eligibility",
    "adis.response_actions",
    "adis.response_approvals",
    "adis.defensive_events",
    "adis.alerts",
    "adis.operator_notifications",
    "adis.monitoring_requests",
    "adis.audit_log",
)
PRIVILEGES: Final = "SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER"


@pytest.fixture
async def api_roles(migrated_database: Database) -> tuple[str, ...]:
    """The Supabase API roles present in the test database; skips on plain PostgreSQL."""
    async with migrated_database.session() as session:
        rows = await session.execute(
            text("SELECT rolname FROM pg_roles WHERE rolname = ANY(:roles)"),
            {"roles": list(API_ROLES)},
        )
        present = {str(name) for (name,) in rows}
    if present == set(API_ROLES):
        return API_ROLES
    message = f"Supabase roles missing: {sorted(set(API_ROLES) - present)}"
    if os.environ.get("TEST_DATABASE_IS_SUPABASE", "").strip() in {"1", "true", "yes"}:
        pytest.fail(message, pytrace=False)
    pytest.skip(f"{message} (plain PostgreSQL)")


async def test_api_roles_have_no_privilege_on_adis(
    migrated_database: Database, api_roles: tuple[str, ...]
) -> None:
    granted: list[str] = []
    async with migrated_database.session() as session:
        for role in api_roles:
            if await session.scalar(
                text("SELECT has_schema_privilege(:role, 'adis', 'USAGE, CREATE')"),
                {"role": role},
            ):
                granted.append(f"{role}: schema adis")
            for table in TABLES:
                if await session.scalar(
                    text("SELECT has_table_privilege(:role, :table, :privileges)"),
                    {"role": role, "table": table, "privileges": PRIVILEGES},
                ):
                    granted.append(f"{role}: {table}")

    assert granted == []


async def test_row_level_security_backs_up_the_missing_grants(
    migrated_database: Database, api_roles: tuple[str, ...]
) -> None:
    async with migrated_database.session() as session:
        rows = await session.execute(
            text(
                "SELECT c.relname, c.relrowsecurity FROM pg_class c "
                "JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = 'adis' AND c.relkind = 'r'"
            )
        )
        protected = {str(name): bool(enabled) for name, enabled in rows}

    assert protected == {
        "security_events": True,
        "agents": True,
        "feature_vectors": True,
        "alembic_version": True,
        "model_versions": True,
        "model_version_events": True,
        "anomaly_results": True,
        "threats": True,
        "threat_events": True,
        "cluster_runs": True,
        "clusters": True,
        "cluster_members": True,
        "threat_anomalies": True,
        "policy_decisions": True,
        "cluster_noise": True,
        "detection_calibrations": True,
        "event_labels": True,
        "execution_eligibility": True,
        "response_actions": True,
        "response_approvals": True,
        "defensive_events": True,
        "alerts": True,
        "operator_notifications": True,
        "monitoring_requests": True,
        "audit_log": True,
    }


async def test_api_roles_cannot_read_stored_events(
    migrated_database: Database, api_roles: tuple[str, ...]
) -> None:
    async with migrated_database.transaction() as session:
        await SecurityEventRepository(session).store_events_batch([parse_canonical_event(system())])

    for role in api_roles:
        async with migrated_database.session() as session:
            if not await session.scalar(
                text("SELECT pg_has_role(current_user, :role, 'MEMBER')"), {"role": role}
            ):
                pytest.skip(f"the test user cannot act as {role}")
            await session.execute(text(f'SET LOCAL ROLE "{role}"'))
            with pytest.raises(ProgrammingError, match="permission denied"):
                await session.execute(text("SELECT count(*) FROM adis.security_events"))
