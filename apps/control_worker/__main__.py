"""Run the control worker with ``python -m apps.control_worker``."""

import asyncio
import contextlib
import logging
import signal
import sys

from apps.control_worker.settings import ControlWorkerSettings
from apps.control_worker.worker import ControlWorker
from packages.config import ConfigurationError, load_settings
from packages.database import Database
from packages.observability import configure_logging

logger = logging.getLogger("adis.control_worker")


async def _serve(settings: ControlWorkerSettings) -> None:
    database = Database.from_settings(settings, application_name="adis-control-worker")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for name in ("SIGINT", "SIGTERM"):
        with contextlib.suppress(NotImplementedError, AttributeError, ValueError):
            loop.add_signal_handler(getattr(signal, name), stop.set)
    worker = ControlWorker(settings, database)
    logger.info(
        "control worker started",
        extra={"action": "control_worker_started", "host_id": settings.control_worker_id},
    )
    try:
        await worker.run(stop)
    finally:
        await database.dispose()


def main() -> int:
    """Load settings and run until interrupted."""
    try:
        settings = load_settings(ControlWorkerSettings)
    except ConfigurationError as error:
        logging.basicConfig(level=logging.ERROR)
        logger.error("%s", error)
        return 2
    configure_logging(settings)
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_serve(settings))
    return 0


if __name__ == "__main__":
    sys.exit(main())
