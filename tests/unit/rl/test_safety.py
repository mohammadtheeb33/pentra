"""The RL environment is offline: no live sources, no production code paths, no I/O reach."""

import ast
import subprocess
import sys
from pathlib import Path
from typing import Any, Final

import numpy as np
import pytest

from ml.rl import (
    ResponseEnvironment,
    SimulatedScenarioSource,
    UnsafeScenarioSourceError,
    evaluate,
)
from ml.rl.evaluation import FixedAgent
from ml.rl.scenarios import SCENARIO_KINDS

ROOT: Final = Path(__file__).resolve().parents[3]
RL_SOURCES: Final = sorted((ROOT / "ml" / "rl").glob("*.py"))
ALLOWED_IMPORTS: Final = frozenset(
    {
        "collections",
        "collections.abc",
        "hashlib",
        "itertools",
        "json",
        "math",
        "pathlib",
        "statistics",
        "typing",
        "numpy",
        "numpy.typing",
        "pydantic",
        "packages.config",
        "packages.response",
    }
)
"""Everything ``ml/rl`` may import besides itself: no network, database, Kafka or process."""

LIVE_MODULES: Final = (
    "aiokafka",
    "sqlalchemy",
    "asyncpg",
    "redis",
    "httpx",
    "apps",
    "packages.kafka",
    "packages.database",
    "packages.redis",
)
"""Clients and ADIS I/O packages. (The standard library's ``socket`` and ``subprocess``
arrive with ``packages.config``'s settings loader; ``ml/rl`` itself may not import them,
which the allowlist above enforces.)"""


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_the_package_is_scanned() -> None:
    names = {path.name for path in RL_SOURCES}

    assert {"environment.py", "scenarios.py", "rewards.py", "evaluation.py"} <= names


@pytest.mark.parametrize("path", RL_SOURCES, ids=lambda path: path.name)
def test_rl_code_imports_only_offline_modules(path: Path) -> None:
    unexpected = {
        module
        for module in _imports(path)
        if not module.startswith("ml.rl") and module not in ALLOWED_IMPORTS
    }

    assert unexpected == set()


def test_importing_the_package_loads_no_live_client() -> None:
    code = (
        "import sys, ml.rl; "
        f"live = {LIVE_MODULES!r}; "
        "print(sorted(m for m in sys.modules if m.split('.')[0] in live or m.startswith(live)))"
    )
    result = subprocess.run(  # noqa: S603 - fixed interpreter and code
        [sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, check=True
    )

    assert result.stdout.strip() == "[]"


def test_no_service_imports_the_rl_package() -> None:
    offenders = [
        str(path.relative_to(ROOT))
        for folder in ("apps", "packages")
        for path in (ROOT / folder).rglob("*.py")
        if any(module == "ml" or module.startswith("ml.") for module in _imports(path))
    ]

    assert offenders == []


class _Source:
    def __init__(self, kind: Any) -> None:  # noqa: ANN401 - deliberately wrong kinds
        self.kind = kind

    def episode(self, rng: np.random.Generator) -> Any:  # noqa: ANN401
        raise AssertionError("an unsafe source must never be asked for an episode")


@pytest.mark.parametrize("kind", ["live", "production", "lab", "SIMULATED", "", None, 1])
def test_only_simulated_or_historical_sources_are_accepted(kind: Any) -> None:  # noqa: ANN401
    with pytest.raises(UnsafeScenarioSourceError, match="simulated or historical"):
        ResponseEnvironment(_Source(kind))


def test_a_source_without_a_kind_is_refused() -> None:
    with pytest.raises(UnsafeScenarioSourceError):
        ResponseEnvironment(object())  # type: ignore[arg-type]


def test_the_accepted_kinds() -> None:
    assert frozenset({"simulated", "historical"}) == SCENARIO_KINDS


def test_containment_actions_are_only_scored() -> None:
    """Even an agent that isolates every step only produces numbers."""
    env = ResponseEnvironment(SimulatedScenarioSource())

    report = evaluate(env, FixedAgent("isolate"), episodes=5, seed=0)

    assert report.action_counts["isolate"] == report.steps
    assert report.mean_return < 0
