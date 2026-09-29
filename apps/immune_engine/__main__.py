"""Immune engine: python -m apps.immune_engine {run,cluster} --help.

``run`` is the Phase 3 worker: it consumes final fused anomalies from ``adis.anomalies``,
opens or joins threats, and stores rule (authoritative) and optional shadow DQN
recommendations. ``cluster`` runs one DBSCAN clustering job. Neither executes a response.
"""

import argparse
import asyncio
import contextlib
import json
import logging
import signal
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from apps.immune_engine.clustering import ClusterInputTooLargeError, ClusterService
from apps.immune_engine.service import ImmuneService, registry_dqn_loader
from apps.immune_engine.settings import ClusteringServiceSettings, ImmuneServiceSettings
from packages.config import ConfigurationError, load_settings
from packages.database import Database
from packages.model_registry.bootstrap import RegistrySettings, create_registry, create_storage
from packages.observability import configure_logging

logger = logging.getLogger("adis.immune_engine")


def _moment(value: str) -> datetime:
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise argparse.ArgumentTypeError(
            "times must include a UTC offset, e.g. 2026-09-27T00:00:00Z"
        )
    return moment.astimezone(UTC)


def main() -> int:
    """Run a command; exit 0 on success, 1 on a failed run, 2 on bad configuration."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run", help="Run the Phase 3 worker (adis.anomalies to recommendations)")
    cluster = commands.add_parser(
        "cluster", help="Cluster the anomalies detected in one window (DBSCAN)"
    )
    cluster.add_argument("--until", type=_moment, help="Window end (default: now)")
    cluster.add_argument(
        "--since", type=_moment, help="Window start (default: until - CLUSTER_WINDOW_HOURS)"
    )
    cluster.add_argument("--report", type=Path, help="Also write the JSON summary to this file")
    args = parser.parse_args()
    if args.command == "run":
        return _run()
    try:
        settings = load_settings(ClusteringServiceSettings)
    except ConfigurationError as error:
        logging.basicConfig(level=logging.ERROR, format="%(message)s")
        logger.error("%s", error)
        return 2
    configure_logging(settings)
    until = args.until or datetime.now(UTC)
    since = args.since or until - timedelta(hours=settings.cluster_window_hours)
    try:
        report = asyncio.run(_cluster(settings, since, until))
    except (ClusterInputTooLargeError, SQLAlchemyError, ValidationError, ValueError) as error:
        logger.error(
            "clustering failed",
            extra={"action": "cluster_run_failed", "error_type": type(error).__name__},
        )
        return 1
    document = json.dumps(report, indent=2, sort_keys=True)
    if args.report is not None:
        args.report.write_text(document + "\n", encoding="utf-8")
    sys.stdout.write(document + "\n")
    return 0


def _run() -> int:
    try:
        settings = load_settings(ImmuneServiceSettings)
        registry_settings = load_settings(RegistrySettings) if settings.immune_dqn_enabled else None
    except ConfigurationError as error:
        logging.basicConfig(level=logging.ERROR, format="%(message)s")
        logger.error("%s", error)
        return 2
    configure_logging(settings)
    try:
        asyncio.run(_serve(settings, registry_settings))
    except Exception as error:
        logger.error(
            "immune engine stopped on an unrecoverable error",
            extra={"action": "immune_engine_failed", "error_type": type(error).__name__},
        )
        return 1
    return 0


async def _serve(
    settings: ImmuneServiceSettings, registry_settings: RegistrySettings | None
) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(signum, stop.set)
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        if registry_settings is None:
            await ImmuneService.from_settings(settings, database).run(stop)
            return
        async with create_storage(registry_settings) as storage:
            loader = registry_dqn_loader(
                create_registry(database, storage),
                model_name=settings.immune_dqn_model_name,
                expected_version=settings.immune_dqn_model_version,
            )
            await ImmuneService.from_settings(settings, database, dqn_loader=loader).run(stop)


async def _cluster(
    settings: ClusteringServiceSettings, since: datetime, until: datetime
) -> dict[str, object]:
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        service = ClusterService.from_settings(settings, database)
        return dict((await service.run(window_start=since, window_end=until)).to_json())


if __name__ == "__main__":
    sys.exit(main())
