"""Evaluation never promotes: no activation anywhere, candidacy only behind the gates."""

import ast
from pathlib import Path
from typing import Final

import pytest

ROOT: Final = Path(__file__).resolve().parents[3]
EVALUATION: Final = sorted((ROOT / "ml" / "evaluation" / "policies").glob("*.py"))
ML_SOURCES: Final = sorted((ROOT / "ml").rglob("*.py"))


def _attributes(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}


def _imports(path: Path) -> set[str]:
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
    return found


def test_the_sources_are_scanned() -> None:
    assert {path.name for path in EVALUATION} >= {"gates.py", "registered.py", "comparison.py"}


def test_no_offline_code_activates_a_model() -> None:
    offenders = [
        str(path.relative_to(ROOT))
        for path in ML_SOURCES
        if "activate_version" in _attributes(path)
    ]

    assert offenders == []


def test_only_the_gate_makes_a_dqn_a_candidate() -> None:
    callers = {
        str(path.relative_to(ROOT)).replace("\\", "/")
        for path in ML_SOURCES
        if "mark_candidate" in _attributes(path)
    }

    assert "ml/evaluation/policies/registered.py" in callers
    assert not any(caller.startswith("ml/training/dqn/") for caller in callers)
    # The other callers train other families: Isolation Forest, Autoencoder, a network's
    # novelty baseline and its fusion calibration (Step 2.12), its known-threat classifier
    # (Step 2.13). None of them registers a DQN.
    assert callers - {"ml/evaluation/policies/registered.py"} == {
        "ml/training/registered.py",
        "ml/training/registered_autoencoder.py",
        "ml/training/network_detectors.py",
        "ml/training/network_calibration.py",
        "ml/training/known_threat.py",
    }


@pytest.mark.parametrize("path", EVALUATION, ids=lambda path: path.name)
def test_evaluation_reaches_no_service_or_transport(path: Path) -> None:
    forbidden = ("apps", "packages.kafka", "aiokafka", "httpx", "socket", "subprocess")

    assert not any(
        module == root or module.startswith(f"{root}.")
        for module in _imports(path)
        for root in forbidden
    )


@pytest.mark.parametrize(
    "name", ["comparison.py", "metrics.py", "gates.py", "report.py", "scenarios.py"]
)
def test_the_evaluation_core_has_no_registry_access(name: str) -> None:
    modules = _imports(ROOT / "ml" / "evaluation" / "policies" / name)

    assert not any(
        module.startswith(("packages.model_registry", "packages.database")) for module in modules
    )
