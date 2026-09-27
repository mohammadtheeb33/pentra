"""Trusted backend registry administration: python -m packages.model_registry --help."""

import argparse
import asyncio
import json
import logging
import sys
from pathlib import Path

from pydantic import ValidationError

from packages.config import ConfigurationError, load_settings
from packages.database import Database
from packages.detection.artifacts import deserialize_model
from packages.detection.errors import DetectionError
from packages.model_registry.bootstrap import RegistrySettings, create_registry, create_storage
from packages.model_registry.domain import AuditContext, ModelKey, TrainingRun
from packages.model_registry.errors import RegistryError
from packages.observability import configure_logging

logger = logging.getLogger(__name__)


def main() -> int:
    """Read exact identities and explicit operator attribution; never auto-activate."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=["list", "show", "active", "history", "activate", "retire", "fail", "import-local"],
    )
    parser.add_argument("--model-type", default="isolation_forest")
    parser.add_argument("--model-name", default="isolation_forest")
    parser.add_argument("--version")
    parser.add_argument("--actor")
    parser.add_argument("--reason")
    parser.add_argument("--artifact", type=Path, help="Existing Step 2.3 .adis file to import")
    args = parser.parse_args()
    if args.action not in ("list", "active") and not args.version:
        parser.error("this action requires --version")
    if args.action in ("activate", "retire", "fail", "import-local") and (
        not args.actor or not args.reason
    ):
        parser.error("state changes require --actor and --reason")
    if args.action == "import-local" and not args.artifact:
        parser.error("import-local requires --artifact")
    try:
        settings = load_settings(RegistrySettings)
        configure_logging(settings)
        asyncio.run(_run(settings, args))
    except (
        ConfigurationError,
        ValidationError,
        RegistryError,
        DetectionError,
        OSError,
        ValueError,
    ) as error:
        logger.error(
            "registry command failed",
            extra={"action": "registry_command_failed", "error_type": type(error).__name__},
        )
        return 2
    return 0


async def _run(settings: RegistrySettings, args: argparse.Namespace) -> None:
    async with (
        Database.from_settings(settings, application_name=settings.app_name) as database,
        create_storage(settings) as storage,
    ):
        registry = create_registry(database, storage)
        output: object
        if args.action == "list":
            output = [
                entry.model_dump(mode="json")
                for entry in await registry.list_versions(
                    model_type=args.model_type, model_name=args.model_name
                )
            ]
        elif args.action == "active":
            output = (
                await registry.get_active_version(args.model_type, model_name=args.model_name)
            ).model_dump(mode="json")
        else:
            key = ModelKey(
                model_type=args.model_type, model_name=args.model_name, version=args.version
            )
            if args.action == "show":
                output = (await registry.get_version(key)).model_dump(mode="json")
            elif args.action == "history":
                output = [event.model_dump(mode="json") for event in await registry.history(key)]
            else:
                audit = AuditContext(actor=args.actor, reason=args.reason)
                if args.action == "activate":
                    entry = await registry.activate_version(key, audit=audit)
                elif args.action == "retire":
                    entry = await registry.retire_version(key, audit=audit)
                elif args.action == "fail":
                    entry = await registry.mark_failed(key, audit=audit)
                else:
                    if key.model_type != "isolation_forest":
                        raise ValueError("local import currently supports Isolation Forest only")
                    data = await asyncio.to_thread(args.artifact.read_bytes)
                    model = await asyncio.to_thread(
                        deserialize_model, data, expected_version=key.version
                    )
                    meta = model.metadata
                    await registry.register_training_run(
                        TrainingRun(
                            key=key,
                            feature_schema_version=meta.preprocessing.feature_schema_version,
                            preprocessing_version=meta.preprocessing.preprocessing_version,
                            training_dataset={
                                "source": "step23_local_import",
                                "provenance": meta.provenance.model_dump(mode="json"),
                                "timing_note": "legacy start unavailable; trained_at used",
                            },
                            hyperparameters=meta.parameters.model_dump(mode="json"),
                            training_started_at=meta.trained_at,
                        ),
                        audit=audit,
                    )
                    await registry.register_model_version(
                        key,
                        data,
                        metadata={"artifact_metadata": meta.model_dump(mode="json")},
                        metrics={},
                        audit=audit,
                    )
                    entry = await registry.mark_candidate(key, audit=audit)
                output = entry.model_dump(mode="json")
    sys.stdout.write(json.dumps(output, indent=2, allow_nan=False) + "\n")


if __name__ == "__main__":
    sys.exit(main())
