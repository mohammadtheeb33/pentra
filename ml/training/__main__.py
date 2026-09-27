"""Train from the feature repository: python -m ml.training --help."""

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from ml.datasets.features import DatabaseFeatureSource
from ml.training.isolation_forest import train_from_source
from ml.training.registered import train_registered
from ml.training.split import SplitPlan
from packages.config import (
    AppSettings,
    ConfigurationError,
    DatabaseSettings,
    ModelStorageSettings,
    load_settings,
)
from packages.database import Database
from packages.detection.artifacts import LocalArtifactStore, serialize_model
from packages.detection.errors import DetectionError
from packages.detection.model import ForestParameters
from packages.model_registry.bootstrap import RegistrySettings, create_registry, create_storage
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.errors import RegistryError
from packages.observability import configure_logging

logger = logging.getLogger("adis.training")


class TrainingSettings(AppSettings, DatabaseSettings, ModelStorageSettings):
    """Offline training needs the database and artifact directory, not Kafka credentials."""


def main() -> int:
    """Read explicit split/parameter files, train, evaluate and write an immutable artifact."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--split-plan",
        type=Path,
        required=True,
        help="JSON with since/train_until/validation_until/test_until",
    )
    parser.add_argument("--model-version", required=True)
    parser.add_argument("--model-name", default="isolation_forest")
    parser.add_argument(
        "--actor",
        default="adis-training",
        help="Trusted backend caller recorded in the lifecycle journal",
    )
    parser.add_argument(
        "--local-only",
        action="store_true",
        help="Explicit Step 2.3 offline export; no registry entry or activation",
    )
    parser.add_argument(
        "--parameters", type=Path, help="ForestParameters JSON; safe defaults when omitted"
    )
    parser.add_argument(
        "--anomaly-threshold", type=float, help="Override the training-derived threshold (0..1)"
    )
    parser.add_argument("--max-vectors", type=int, default=100_000)
    parser.add_argument(
        "--report", type=Path, required=True, help="New JSON report path; never overwritten"
    )
    args = parser.parse_args()
    try:
        settings: TrainingSettings | RegistrySettings
        if args.local_only:
            settings = load_settings(TrainingSettings)
        else:
            settings = load_settings(RegistrySettings)
        configure_logging(settings)
        plan = SplitPlan.model_validate_json(args.split_plan.read_bytes())
        parameters = (
            ForestParameters()
            if args.parameters is None
            else ForestParameters.model_validate_json(args.parameters.read_bytes())
        )
        asyncio.run(_train(settings, plan, parameters, args))
    except (
        ConfigurationError,
        ValidationError,
        DetectionError,
        ValueError,
        OSError,
        SQLAlchemyError,
        RegistryError,
    ) as error:
        logger.error(
            "training failed",
            extra={
                "action": "isolation_forest_training_failed",
                "error_type": type(error).__name__,
            },
        )
        return 2
    return 0


async def _train(
    settings: TrainingSettings | RegistrySettings,
    plan: SplitPlan,
    parameters: ForestParameters,
    args: argparse.Namespace,
) -> None:
    if args.report.exists():
        raise ValueError("report already exists")
    entry = None
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        if isinstance(settings, RegistrySettings):
            async with create_storage(settings) as storage:
                result, entry = await train_registered(
                    DatabaseFeatureSource(database, max_vectors=args.max_vectors),
                    create_registry(database, storage),
                    key=ModelKey(
                        model_type="isolation_forest",
                        model_name=args.model_name,
                        version=args.model_version,
                    ),
                    plan=plan,
                    parameters=parameters,
                    anomaly_threshold=args.anomaly_threshold,
                    audit=AuditContext(
                        actor=args.actor, reason="offline training and held-out evaluation"
                    ),
                )
        else:
            result = await train_from_source(
                DatabaseFeatureSource(database, max_vectors=args.max_vectors),
                plan=plan,
                model_version=args.model_version,
                parameters=parameters,
                anomaly_threshold=args.anomaly_threshold,
            )
            data = await asyncio.to_thread(serialize_model, result.model)
            await LocalArtifactStore(settings.model_local_cache).write(args.model_version, data)
    report: dict[str, object] = {
        "metadata": result.model.metadata.model_dump(mode="json"),
        "validation": result.validation.model_dump(),
        "test": result.test.model_dump(),
    }
    if entry is not None:
        report["registry"] = entry.model_dump(mode="json")
    await asyncio.to_thread(_write_report, args.report, report)


def _write_report(path: Path, report: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        json.dump(report, output, indent=2, allow_nan=False)
        output.write("\n")


if __name__ == "__main__":
    sys.exit(main())
