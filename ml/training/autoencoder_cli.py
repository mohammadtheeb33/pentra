"""Train a registry-backed Autoencoder: python -m ml.training.autoencoder_cli --help."""

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from ml.datasets.features import DatabaseFeatureSource
from ml.training.registered_autoencoder import train_registered
from ml.training.split import SplitPlan
from packages.autoencoder.metadata import AEParameters, NormalDataPolicy
from packages.config import ConfigurationError, load_settings
from packages.database import Database
from packages.detection.errors import DetectionError
from packages.model_registry.bootstrap import RegistrySettings, create_registry, create_storage
from packages.model_registry.domain import AuditContext, ModelKey
from packages.model_registry.errors import RegistryError
from packages.observability import configure_logging

logger = logging.getLogger("adis.autoencoder.training")


def _labels(path: Path | None) -> dict[UUID, int] | None:
    if path is None:
        return None
    document = json.loads(path.read_bytes())
    if not isinstance(document, dict) or any(
        type(value) is not int or value not in (0, 1) for value in document.values()
    ):
        raise ValueError("labels must be a JSON vector-ID to integer 0/1 map")
    return {UUID(key): value for key, value in document.items()}


def main() -> int:
    """Require normal-data policy; train/evaluate and publish a candidate, never activate."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--split-plan", type=Path, required=True)
    parser.add_argument(
        "--normal-policy",
        type=Path,
        required=True,
        help="NormalDataPolicy JSON; required even without labels",
    )
    parser.add_argument(
        "--labels", type=Path, help="External feature-vector ID -> integer 0=normal/1=anomaly JSON"
    )
    parser.add_argument(
        "--parameters", type=Path, help="AEParameters JSON; CPU defaults if omitted"
    )
    parser.add_argument("--model-name", default="autoencoder")
    parser.add_argument("--model-version", required=True)
    parser.add_argument("--actor", default="adis-training")
    parser.add_argument("--max-vectors", type=int, default=100_000)
    parser.add_argument(
        "--checkpoint",
        type=Path,
        help="New best checkpoint path; defaults under MODEL_LOCAL_CACHE/autoencoder/name/version",
    )
    parser.add_argument(
        "--report", type=Path, required=True, help="New JSON report; never overwritten"
    )
    args = parser.parse_args()
    try:
        settings = load_settings(RegistrySettings)
        configure_logging(settings)
        plan = SplitPlan.model_validate_json(args.split_plan.read_bytes())
        policy = NormalDataPolicy.model_validate_json(args.normal_policy.read_bytes())
        parameters = (
            AEParameters()
            if args.parameters is None
            else AEParameters.model_validate_json(args.parameters.read_bytes())
        )
        asyncio.run(_train(settings, plan, policy, parameters, args))
    except (
        ConfigurationError,
        ValidationError,
        DetectionError,
        RegistryError,
        SQLAlchemyError,
        ValueError,
        OSError,
    ) as error:
        logger.error(
            "Autoencoder training failed",
            extra={
                "action": "autoencoder_training_failed",
                "error_type": type(error).__name__,
            },
        )
        return 2
    return 0


async def _train(
    settings: RegistrySettings,
    plan: SplitPlan,
    policy: NormalDataPolicy,
    parameters: AEParameters,
    args: argparse.Namespace,
) -> None:
    if args.report.exists():
        raise ValueError("report already exists")
    key = ModelKey(model_type="autoencoder", model_name=args.model_name, version=args.model_version)
    checkpoint = (
        args.checkpoint
        or settings.model_local_cache / key.model_type / key.model_name / key.version / "best.pt"
    )
    if checkpoint.exists():
        raise ValueError("checkpoint already exists; choose a new run/version")
    labels = _labels(args.labels)
    async with (
        Database.from_settings(settings, application_name=settings.app_name) as database,
        create_storage(settings) as storage,
    ):
        result, entry = await train_registered(
            DatabaseFeatureSource(database, max_vectors=args.max_vectors),
            create_registry(database, storage),
            key=key,
            plan=plan,
            parameters=parameters,
            normal_policy=policy,
            labels=labels,
            checkpoint_path=checkpoint,
            audit=AuditContext(
                actor=args.actor, reason="offline AE normal-cohort training and held-out evaluation"
            ),
        )
    report: dict[str, object] = {
        "metadata": result.model.metadata.model_dump(mode="json"),
        "training": result.training.model_dump(mode="json"),
        "normal_validation": result.normal_validation.model_dump(mode="json"),
        "validation": result.validation.model_dump(mode="json"),
        "test": result.test.model_dump(mode="json"),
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
