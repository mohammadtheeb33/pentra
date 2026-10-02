"""Workspace-level guards for the ADIS repository foundation."""

import importlib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
ENV_EXAMPLE = REPO_ROOT / ".env.example"

WORKSPACE_PACKAGES = (
    "apps.api",
    "apps.detector",
    "apps.immune_engine",
    "apps.response_engine",
    "apps.agent",
    "apps.feature_generator",
    "packages.config",
    "packages.events",
    "packages.features",
    "packages.kafka",
    "packages.database",
    "packages.redis",
    "packages.observability",
    "packages.clustering",
    "packages.dqn",
    "packages.immune",
    "packages.immune_memory",
    "packages.response",
    "packages.threats",
    "packages.security",
    "ml.datasets",
    "ml.training",
    "ml.evaluation",
    "ml.evaluation.policies",
    "ml.rl",
    "ml.training.dqn",
)

SECRET_MARKERS = ("PASSWORD", "SECRET", "TOKEN", "_KEY")


def _read_env_example() -> dict[str, str]:
    """Parse ``KEY=value`` lines from ``.env.example``, ignoring comments and blanks."""
    entries: dict[str, str] = {}
    for raw_line in ENV_EXAMPLE.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        assert separator, f"malformed line in .env.example: {raw_line!r}"
        entries[key.strip()] = value.strip()
    return entries


@pytest.mark.parametrize("module_name", WORKSPACE_PACKAGES)
def test_workspace_package_is_importable_and_documented(module_name: str) -> None:
    module = importlib.import_module(module_name)

    assert module.__doc__, f"{module_name} must document its responsibility"


def test_env_example_defaults_to_dry_run() -> None:
    env = _read_env_example()

    assert env.get("DRY_RUN") == "true"


def test_env_example_contains_no_secret_values() -> None:
    env = _read_env_example()

    populated_secrets = [
        key for key, value in env.items() if any(m in key for m in SECRET_MARKERS) and value
    ]

    assert populated_secrets == []
