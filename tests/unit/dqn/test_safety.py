"""The DQN recommends and never acts; training stays offline."""

import ast
import inspect
from pathlib import Path
from typing import Final

import pytest

from packages.dqn.policy import DQNPolicy

ROOT: Final = Path(__file__).resolve().parents[3]
POLICY_SOURCES: Final = sorted((ROOT / "packages" / "dqn").glob("*.py"))
TRAINING_SOURCES: Final = sorted((ROOT / "ml" / "training" / "dqn").glob("*.py"))
POLICY_IMPORTS: Final = frozenset(
    {
        "hashlib",
        "io",
        "itertools",
        "json",
        "math",
        "platform",
        "typing",
        "zipfile",
        "collections.abc",
        "numpy",
        "numpy.typing",
        "pydantic",
        "torch",
        "packages.config",
        "packages.response",
    }
)
"""Everything ``packages/dqn`` may import besides itself: no I/O client, no service code."""

ACTING: Final = ("apps", "packages.kafka", "aiokafka", "httpx", "httpx2", "socket", "subprocess")
REGISTRY: Final = ("packages.model_registry", "packages.database", "sqlalchemy")


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def _within(module: str, roots: tuple[str, ...]) -> bool:
    return any(module == root or module.startswith(f"{root}.") for root in roots)


def test_the_sources_are_scanned() -> None:
    assert {path.name for path in POLICY_SOURCES} >= {"policy.py", "artifacts.py", "network.py"}
    assert {path.name for path in TRAINING_SOURCES} >= {"trainer.py", "registered.py"}


@pytest.mark.parametrize("path", POLICY_SOURCES, ids=lambda path: path.name)
def test_the_policy_package_imports_nothing_that_can_act(path: Path) -> None:
    unexpected = {
        module
        for module in _imports(path)
        if not module.startswith("packages.dqn")
        and module not in POLICY_IMPORTS
        and not module.startswith("torch.")
    }

    assert unexpected == set()


@pytest.mark.parametrize("path", TRAINING_SOURCES, ids=lambda path: path.name)
def test_training_never_reaches_services_or_transport(path: Path) -> None:
    assert not any(_within(module, ACTING) for module in _imports(path))


@pytest.mark.parametrize("name", ["trainer.py", "replay.py", "metrics.py", "checkpoint.py"])
def test_the_training_core_has_no_registry_or_database_access(name: str) -> None:
    path = ROOT / "ml" / "training" / "dqn" / name

    assert not any(_within(module, REGISTRY) for module in _imports(path))


def test_the_training_core_only_uses_the_offline_environment() -> None:
    modules = _imports(ROOT / "ml" / "training" / "dqn" / "trainer.py")

    assert "ml.rl" in modules
    assert not any(_within(module, ("packages.events", "packages.features")) for module in modules)


SHADOW_WIRING: Final = frozenset(
    {"apps/immune_engine/processor.py", "apps/immune_engine/service.py"}
)
"""The reviewed wiring (audit ADIS-P3-001/-010): shadow, recommendation-only DQN decisions."""


def test_only_the_reviewed_shadow_wiring_loads_the_dqn() -> None:
    """Serving DQN recommendations anywhere else must be a new, reviewed change."""
    loaders = {
        str(path.relative_to(ROOT)).replace("\\", "/")
        for path in (ROOT / "apps").rglob("*.py")
        if any(_within(module, ("packages.dqn",)) for module in _imports(path))
    }

    assert loaders == SHADOW_WIRING


def test_no_service_imports_offline_training_code() -> None:
    offenders = [
        str(path.relative_to(ROOT))
        for path in (ROOT / "apps").rglob("*.py")
        if any(_within(module, ("ml",)) for module in _imports(path))
    ]

    assert offenders == []


def test_the_policy_only_reads_and_recommends() -> None:
    public = {name for name, _ in inspect.getmembers(DQNPolicy) if not name.startswith("_")}

    assert public == {
        "metadata",
        "weights",
        "weights_sha256",
        "policy_version",
        "q_values",
        "recommend",
    }
