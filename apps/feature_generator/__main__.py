"""Run streaming feature generation: ``python -m apps.feature_generator``."""

import asyncio
import contextlib
import logging
import signal
import sys

from apps.feature_generator.service import FeatureGeneratorService
from apps.feature_generator.settings import FeatureGeneratorServiceSettings
from packages.config import ConfigurationError, load_settings
from packages.kafka import KafkaConfigurationError
from packages.observability import configure_logging

logger = logging.getLogger("adis.feature_generator")

EXIT_OK = 0
EXIT_CONFIGURATION = 2


def main() -> int:
    """Load settings, configure JSON logging and consume until SIGINT/SIGTERM."""
    try:
        settings = load_settings(FeatureGeneratorServiceSettings)
    except ConfigurationError as error:
        logging.basicConfig(level=logging.ERROR, format="%(message)s")
        logger.error("%s", error)
        return EXIT_CONFIGURATION
    configure_logging(settings)
    try:
        asyncio.run(_serve(settings))
    except KafkaConfigurationError as error:
        logger.error("%s", error, extra={"action": "feature_generator_configuration_error"})
        return EXIT_CONFIGURATION
    return EXIT_OK


async def _serve(settings: FeatureGeneratorServiceSettings) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        # Not supported on Windows; Ctrl+C then cancels the run, which still cleans up.
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
    await FeatureGeneratorService.from_settings(settings).run(stop)


if __name__ == "__main__":
    sys.exit(main())
