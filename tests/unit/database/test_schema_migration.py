"""The migration and the ORM models describe the same schema (checked without a database).

The migration's offline SQL is compared with the DDL SQLAlchemy compiles from the models,
column by column, constraint by constraint and index by index. The integration suite
additionally runs ``alembic check`` against a real database.
"""

import io
import re
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy.dialects import postgresql
from sqlalchemy.schema import CreateIndex, CreateTable

from packages.database import ADIS_SCHEMA, Base, models

REPO_ROOT = Path(__file__).resolve().parents[3]
_TABLE = re.compile(r"CREATE TABLE (?P<name>\S+) \((?P<body>.*?)\n\)", re.DOTALL)
_ALTERED = re.compile(
    r"^ALTER TABLE (?P<name>\S+) "
    r"(?:ADD COLUMN (?P<column>.*)|ADD (?P<clause>CONSTRAINT .*)"
    r"|DROP CONSTRAINT (?P<dropped>\S+)|DROP COLUMN (?P<dropped_column>\S+)"
    r"|ALTER COLUMN (?P<not_null>\S+) SET NOT NULL);$",
    re.MULTILINE,
)
_DIALECT = postgresql.dialect()  # type: ignore[no-untyped-call]


def _offline_sql(*, upgrade: bool) -> str:
    buffer = io.StringIO()
    config = Config(output_buffer=buffer)
    config.set_main_option("script_location", str(REPO_ROOT / "packages/database/migrations"))
    config.set_main_option("path_separator", "os")
    if upgrade:
        command.upgrade(config, "head", sql=True)
    else:
        command.downgrade(config, "head:base", sql=True)
    return buffer.getvalue()


def _normalize(line: str) -> str:
    return " ".join(line.strip().rstrip(",").split())


def _table_lines(sql: str) -> dict[str, set[str]]:
    """Each table's column and constraint lines, including constraints added later."""
    tables = {
        match["name"]: {_normalize(line) for line in match["body"].splitlines() if line.strip()}
        for match in _TABLE.finditer(sql)
    }
    # Schema evolution, in order: ALTER TABLE ... ADD/DROP CONSTRAINT and ADD/DROP COLUMN.
    for match in _ALTERED.finditer(sql):
        lines = tables[match["name"]]
        if match["column"] is not None:
            lines.add(_normalize(match["column"]))
        elif match["dropped_column"] is not None:
            lines -= {line for line in lines if line.startswith(f"{match['dropped_column']} ")}
        elif match["clause"] is not None:
            lines.add(_normalize(match["clause"]))
        elif match["not_null"] is not None:
            column = next(line for line in lines if line.startswith(f"{match['not_null']} "))
            lines.discard(column)
            lines.add(f"{column} NOT NULL")
        else:
            lines -= {line for line in lines if line.startswith(f"CONSTRAINT {match['dropped']} ")}
    return tables


def _index_statements(sql: str) -> set[str]:
    """Indexes the upgrade leaves in place: created, minus those dropped later."""
    created: dict[str, str] = {}
    for line in sql.splitlines():
        statement = _normalize(line).rstrip(";")
        if statement.startswith(("CREATE INDEX", "CREATE UNIQUE INDEX")):
            name = statement.removeprefix("CREATE UNIQUE INDEX ").removeprefix("CREATE INDEX ")
            created[name.split(" ", 1)[0]] = statement
        elif statement.startswith("DROP INDEX "):
            created.pop(statement.removeprefix("DROP INDEX ").split(".")[-1], None)
    return set(created.values())


@pytest.fixture(scope="module")
def upgrade_sql() -> str:
    return _offline_sql(upgrade=True)


def _model_ddl() -> tuple[dict[str, set[str]], set[str]]:
    assert models.__name__  # tables are registered on import
    tables: dict[str, set[str]] = {}
    indexes: set[str] = set()
    for table in Base.metadata.sorted_tables:
        tables.update(_table_lines(str(CreateTable(table).compile(dialect=_DIALECT))))
        indexes |= {
            _normalize(str(CreateIndex(index).compile(dialect=_DIALECT))) for index in table.indexes
        }
    return tables, indexes


def test_migration_creates_exactly_the_model_tables(upgrade_sql: str) -> None:
    migrated = {
        name: lines
        for name, lines in _table_lines(upgrade_sql).items()
        if name != f"{ADIS_SCHEMA}.alembic_version"
    }
    modeled, _ = _model_ddl()

    assert set(migrated) == {
        "adis.agents",
        "adis.security_events",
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
        "adis.event_labels",
        "adis.detection_calibrations",
        "adis.execution_eligibility",
        "adis.response_actions",
        "adis.response_approvals",
        "adis.defensive_events",
        "adis.alerts",
        "adis.operator_notifications",
        "adis.monitoring_requests",
        "adis.audit_log",
        "adis.threat_fingerprints",
        "adis.immune_memory",
        "adis.immune_memory_encounters",
        "adis.immune_memory_learning",
        "adis.control_jobs",
        "adis.network_profiles",
        "adis.control_workers",
        "adis.workspaces",
        "adis.workspace_members",
        "adis.detector_bundles",
        "adis.network_active_bundles",
        "adis.network_detection_events",
        "adis.feature_state_gaps",
        "adis.detection_incidents",
        "adis.detection_activities",
        "adis.detection_activity_members",
        "adis.entity_daily_profiles",
        "adis.profile_snapshots",
        "adis.detection_context_entries",
        "adis.sensor_gaps",
        "adis.detector_bundle_roles",
    }
    for name, lines in modeled.items():
        assert migrated[name] == lines, f"{name} differs between migration and models"


def test_migration_creates_exactly_the_model_indexes(upgrade_sql: str) -> None:
    _, modeled = _model_ddl()

    assert _index_statements(upgrade_sql) == modeled


def test_row_level_security_is_enabled(upgrade_sql: str) -> None:
    for table in (
        "agents",
        "security_events",
        "feature_vectors",
        "alembic_version",
        "model_versions",
        "model_version_events",
        "anomaly_results",
        "threats",
        "threat_events",
        "cluster_runs",
        "clusters",
        "cluster_members",
        "event_labels",
        "detection_calibrations",
        "execution_eligibility",
        "response_actions",
        "response_approvals",
        "defensive_events",
        "alerts",
        "operator_notifications",
        "monitoring_requests",
        "audit_log",
        "threat_fingerprints",
        "immune_memory",
        "immune_memory_encounters",
        "immune_memory_learning",
        "control_jobs",
        "network_profiles",
        "control_workers",
        "workspaces",
        "workspace_members",
        "detector_bundles",
        "network_active_bundles",
        "network_detection_events",
        "feature_state_gaps",
        "detection_incidents",
        "detection_activities",
        "detection_activity_members",
        "entity_daily_profiles",
        "profile_snapshots",
        "detection_context_entries",
        "sensor_gaps",
        "detector_bundle_roles",
    ):
        assert f"ALTER TABLE adis.{table} ENABLE ROW LEVEL SECURITY;" in upgrade_sql


def test_downgrade_drops_every_table() -> None:
    downgrade_sql = _offline_sql(upgrade=False)

    assert (
        downgrade_sql.index("DROP TABLE adis.feature_vectors")
        < downgrade_sql.index("DROP TABLE adis.security_events")
        < downgrade_sql.index("DROP TABLE adis.agents")
    )
    assert (
        downgrade_sql.index("DROP TABLE adis.threat_events")
        < downgrade_sql.index("DROP TABLE adis.threats")
        < downgrade_sql.index("DROP TABLE adis.security_events")
    )
    assert "DROP FUNCTION adis.guard_threat()" in downgrade_sql
    assert downgrade_sql.index("DROP TABLE adis.threat_fingerprints") < downgrade_sql.index(
        "DROP TABLE adis.threats"
    )
    assert (
        downgrade_sql.index("DROP TABLE adis.immune_memory_encounters")
        < downgrade_sql.index("DROP TABLE adis.immune_memory;")
        < downgrade_sql.index("DROP TABLE adis.response_actions")
    )
    assert "DROP FUNCTION adis.guard_immune_memory()" in downgrade_sql


def test_single_head_revision() -> None:
    config = Config()
    config.set_main_option("script_location", str(REPO_ROOT / "packages/database/migrations"))
    config.set_main_option("path_separator", "os")

    from alembic.script import ScriptDirectory

    assert len(ScriptDirectory.from_config(config).get_heads()) == 1
