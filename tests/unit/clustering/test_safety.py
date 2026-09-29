"""Clustering describes and never acts; it reads derived telemetry only."""

import ast
import re
from pathlib import Path
from typing import Final

import pytest

from packages.database.repositories.clusters import ASSIGN_THREATS, LOAD_POINTS

ROOT: Final = Path(__file__).resolve().parents[3]
CLUSTERING_SOURCES: Final = sorted(
    [
        *(ROOT / "packages" / "clustering").glob("*.py"),
        ROOT / "packages" / "database" / "repositories" / "clusters.py",
        ROOT / "apps" / "immune_engine" / "clustering.py",
        ROOT / "apps" / "immune_engine" / "__main__.py",
        ROOT / "apps" / "immune_engine" / "settings.py",
    ]
)
FORBIDDEN: Final = (
    "packages.response",
    "apps.response_engine",
    "packages.kafka",
    "aiokafka",
    "subprocess",
    "socket",
    "httpx",
    "httpx2",
)


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


@pytest.mark.parametrize(
    "path", CLUSTERING_SOURCES, ids=lambda path: path.relative_to(ROOT).as_posix()
)
def test_clustering_cannot_reach_responses_or_publish(path: Path) -> None:
    for module in _imports(path):
        assert not any(module == bad or module.startswith(f"{bad}.") for bad in FORBIDDEN), (
            f"{path.name} imports {module}"
        )


def test_inputs_come_from_derived_tables_only() -> None:
    sql = str(LOAD_POINTS)
    assert "security_events" not in sql  # raw telemetry is never read
    assert set(re.findall(r"adis\.(\w+)", sql)) == {"anomaly_results", "feature_vectors"}
    # The payload is touched only to read the statistical detector's feature names.
    assert re.findall(r"payload[^\n]*", sql) == [
        "payload #> '{detector_results,statistical,result,top_features}'"
    ]


def test_threats_only_gain_a_cluster_reference() -> None:
    sql = " ".join(str(ASSIGN_THREATS).split())
    assert "SET cluster_id = choice.cluster_id FROM" in sql
    for column in ("status", "severity", "known_threat", "anomaly_score", "confidence", "metadata"):
        assert f"{column} =" not in sql.split("SET", 1)[1].split("FROM", 1)[0]
