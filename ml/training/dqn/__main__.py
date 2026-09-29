"""Train a DQN offline and seal it in the registry: python -m ml.training.dqn --help.

Episodes come from the simulator (default, optionally configured with --simulation) or
from labelled historical JSONL (--historical). The result is a sealed,
recommendation-only artifact still in ``training``. It becomes a candidate only by
passing the acceptance gates (python -m ml.evaluation.policies); activation stays an
explicit operator action, and nothing here can execute a response.
"""

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from ml.rl import (
    EnvironmentConfig,
    HistoricalScenarioSource,
    ResponseEnvironment,
    SimulatedScenarioSource,
    SimulationConfig,
    load_historical_jsonl,
)
from ml.rl.scenarios import ScenarioSource
from ml.training.dqn.registered import train_registered
from packages.config import ConfigurationError, load_settings
from packages.database import Database
from packages.dqn.errors import DQNError
from packages.dqn.metadata import DQNParameters
from packages.model_registry.bootstrap import RegistrySettings, create_registry, create_storage
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.errors import RegistryError
from packages.observability import configure_logging

logger = logging.getLogger("adis.dqn.training")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model-name", default="dqn")
    parser.add_argument("--model-version", required=True)
    parser.add_argument("--parameters", type=Path, help="DQNParameters JSON; defaults if omitted")
    parser.add_argument("--environment", type=Path, help="EnvironmentConfig JSON (reward included)")
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--simulation", type=Path, help="SimulationConfig JSON")
    source.add_argument("--historical", type=Path, help="Labelled HistoricalStep JSONL")
    parser.add_argument("--actor", default="adis-training")
    parser.add_argument(
        "--checkpoint-dir",
        type=Path,
        help="Checkpoint directory; defaults to MODEL_LOCAL_CACHE/dqn/<name>/<version>",
    )
    parser.add_argument("--checkpoint-every", type=int, default=50, help="Episodes; 0 = at end")
    parser.add_argument("--resume", action="store_true", help="Continue a reserved run")
    parser.add_argument("--report", type=Path, required=True, help="New JSON report file")
    return parser


def _source(args: argparse.Namespace) -> ScenarioSource:
    if args.historical is not None:
        return HistoricalScenarioSource(load_historical_jsonl(args.historical))
    config = (
        SimulationConfig()
        if args.simulation is None
        else SimulationConfig.model_validate_json(args.simulation.read_bytes())
    )
    return SimulatedScenarioSource(config)


def main() -> int:
    """Train and seal the artifact (not a candidate); exit 0 on success, 2 on failure."""
    args = _parser().parse_args()
    try:
        settings = load_settings(RegistrySettings)
        configure_logging(settings)
        if args.checkpoint_every < 0:
            raise ValueError("--checkpoint-every must not be negative")
        if args.report.exists():
            raise ValueError("report already exists")
        parameters = (
            DQNParameters()
            if args.parameters is None
            else DQNParameters.model_validate_json(args.parameters.read_bytes())
        )
        environment = (
            EnvironmentConfig()
            if args.environment is None
            else EnvironmentConfig.model_validate_json(args.environment.read_bytes())
        )
        env = ResponseEnvironment(_source(args), environment)
        asyncio.run(_train(settings, env, parameters, args))
    except (
        ConfigurationError,
        ValidationError,
        DQNError,
        RegistryError,
        SQLAlchemyError,
        ValueError,
        OSError,
    ) as error:
        logger.error(
            "DQN training failed",
            extra={"action": "dqn_training_failed", "error_type": type(error).__name__},
        )
        return 2
    return 0


async def _train(
    settings: RegistrySettings,
    env: ResponseEnvironment,
    parameters: DQNParameters,
    args: argparse.Namespace,
) -> None:
    key = ModelKey(model_type="dqn", model_name=args.model_name, version=args.model_version)
    directory = (
        args.checkpoint_dir
        or settings.model_local_cache / key.model_type / key.model_name / key.version
    )
    async with (
        Database.from_settings(settings, application_name=settings.app_name) as database,
        create_storage(settings) as storage,
    ):
        result, entry = await train_registered(
            env,
            create_registry(database, storage),
            key=key,
            parameters=parameters,
            audit=AuditContext(
                actor=args.actor, reason="offline DQN training on simulated or historical episodes"
            ),
            checkpoint_directory=directory,
            checkpoint_every=args.checkpoint_every,
            resume=args.resume,
        )
    report: dict[str, object] = {
        "metadata": result.policy.metadata.model_dump(mode="json"),
        "policy_version": result.policy.policy_version,
        "training": result.training.model_dump(mode="json"),
        "history": [item.model_dump(mode="json") for item in result.history],
        "validation": [point.model_dump(mode="json") for point in result.evaluations],
        "test": {name: summary.model_dump(mode="json") for name, summary in result.test.items()},
        "baseline_policy_version": result.baseline_policy_version,
        "registry": entry.model_dump(mode="json"),
    }
    await asyncio.to_thread(_write_report, args.report, report)


def _write_report(path: Path, report: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, allow_nan=False)
        output.write("\n")


if __name__ == "__main__":
    sys.exit(main())
