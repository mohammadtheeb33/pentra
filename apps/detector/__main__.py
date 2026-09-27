"""Run authoritative fusion or independent Isolation Forest, statistical or AE inference."""

import argparse
import asyncio
import contextlib
import logging
import signal
import sys

from apps.detector.fusion_service import fusion_service
from apps.detector.service import DetectorService
from apps.detector.settings import (
    AutoencoderServiceSettings,
    DetectorServiceSettings,
    FusionServiceSettings,
    StatisticalServiceSettings,
)
from packages.config import (
    ConfigurationError,
    DatabaseSettings,
    SupabaseStorageSettings,
    load_settings,
)
from packages.database import Database
from packages.detection.errors import DetectionError
from packages.kafka import KafkaConfigurationError
from packages.model_registry.bootstrap import create_registry, create_storage
from packages.model_registry.errors import RegistryError
from packages.observability import configure_logging
from packages.statistical.history import DatabaseBaselineSource

logger = logging.getLogger("adis.detector")


class RegistryDetectorSettings(DetectorServiceSettings, DatabaseSettings, SupabaseStorageSettings):
    """Kafka worker plus the backend-only registry/database credentials."""


def main() -> int:
    """Validate settings and run until SIGINT/SIGTERM; startup errors return exit code 2."""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--fusion",
        action="store_true",
        help="Persist and publish authoritative three-detector anomaly results",
    )
    mode.add_argument(
        "--autoencoder",
        action="store_true",
        help="Approved registry-backed Autoencoder; independent AE consumer group",
    )
    mode.add_argument(
        "--statistical",
        action="store_true",
        help="Independent host baseline scores; requires database history, not a model",
    )
    mode.add_argument(
        "--local-artifact",
        action="store_true",
        help="Explicit Step 2.3 offline mode; bypasses registry deployment selection",
    )
    args = parser.parse_args()
    try:
        settings: DetectorServiceSettings | StatisticalServiceSettings
        if args.fusion:
            settings = load_settings(FusionServiceSettings)
        elif args.autoencoder:
            settings = load_settings(AutoencoderServiceSettings)
        elif args.statistical:
            settings = load_settings(StatisticalServiceSettings)
        elif args.local_artifact:
            settings = load_settings(DetectorServiceSettings)
        else:
            settings = load_settings(RegistryDetectorSettings)
    except ConfigurationError as error:
        logging.basicConfig(level=logging.ERROR, format="%(message)s")
        logger.error("%s", error)
        return 2
    configure_logging(settings)
    try:
        asyncio.run(_serve(settings))
    except (DetectionError, KafkaConfigurationError, RegistryError, ValueError) as error:
        logger.error(
            "detector could not run",
            extra={
                "action": "detector_startup_error",
                "error_type": type(error).__name__,
                "reason": str(error),
            },
        )
        return 2
    except KeyboardInterrupt:
        return 0
    return 0


async def _serve(settings: DetectorServiceSettings | StatisticalServiceSettings) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
    if isinstance(settings, FusionServiceSettings):
        async with (
            Database.from_settings(settings, application_name=settings.app_name) as database,
            create_storage(settings) as storage,
        ):
            await fusion_service(settings, create_registry(database, storage), database).run(stop)
    elif isinstance(settings, AutoencoderServiceSettings):
        async with (
            Database.from_settings(settings, application_name=settings.app_name) as database,
            create_storage(settings) as storage,
        ):
            await DetectorService.from_autoencoder(
                settings, create_registry(database, storage)
            ).run(stop)
    elif isinstance(settings, StatisticalServiceSettings):
        async with Database.from_settings(settings, application_name=settings.app_name) as database:
            await DetectorService.from_statistical(settings, DatabaseBaselineSource(database)).run(
                stop
            )
    elif isinstance(settings, RegistryDetectorSettings):
        async with (
            Database.from_settings(settings, application_name=settings.app_name) as database,
            create_storage(settings) as storage,
        ):
            await DetectorService.from_registry(settings, create_registry(database, storage)).run(
                stop
            )
    else:
        await DetectorService.from_settings(settings).run(stop)


if __name__ == "__main__":
    sys.exit(main())
