"""Immune engine: python -m apps.immune_engine {run,cluster,memory} --help.

``run`` is the Phase 3 worker: it consumes final fused anomalies from ``adis.anomalies``,
opens or joins threats, and stores rule (authoritative) and optional shadow DQN
recommendations; with immune memory enabled it also runs the memory learner.
``cluster`` runs one DBSCAN clustering job. ``memory`` works on immune memory: ``learn``
runs one learning cycle, ``rebuild`` recomputes every aggregate from its evidence (a
report; ``--apply`` writes it), ``show`` prints a memory and its encounters. A ``memory``
command writes its JSON result alone on stdout and its log lines on stderr. Nothing here
executes a response.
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
from typing import Any
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from apps.immune_engine.clustering import ClusterInputTooLargeError, ClusterService
from apps.immune_engine.learning import MemoryLearner
from apps.immune_engine.memory import MemoryStore, cache_from_settings
from apps.immune_engine.metrics import ImmuneMetrics
from apps.immune_engine.service import ImmuneService, registry_dqn_loader
from apps.immune_engine.settings import (
    ClusteringServiceSettings,
    ImmuneServiceSettings,
    MemoryCommandSettings,
)
from packages.config import ConfigurationError, RedisSettings, load_settings
from packages.database import Database
from packages.database.repositories import ImmuneMemoryRepository, memory_row_id
from packages.immune_memory import Fingerprint, FingerprintError
from packages.model_registry.bootstrap import RegistrySettings, create_registry, create_storage
from packages.observability import configure_logging
from packages.security.authorization import operator_principal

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
    memory = commands.add_parser("memory", help="Immune memory: learn, rebuild, show")
    memory_commands = memory.add_subparsers(dest="memory_command", required=True)
    memory_commands.add_parser("learn", help="Run one learning cycle")
    rebuild = memory_commands.add_parser(
        "rebuild", help="Recompute every aggregate from its encounters (report only)"
    )
    rebuild.add_argument(
        "--apply", action="store_true", help="Write the recomputed aggregates (audited)"
    )
    rebuild.add_argument("--actor", help="With --apply: the operator (needs memory:correct)")
    rebuild.add_argument("--reason", help="With --apply: why memory is corrected")
    show = memory_commands.add_parser("show", help="A memory and its encounters")
    target = show.add_mutually_exclusive_group(required=True)
    target.add_argument("--fingerprint", help="64 hex characters (behavior/v1)")
    target.add_argument("--threat", type=UUID, help="A threat id: its fingerprint's memory")
    args = parser.parse_args()
    if (
        args.command == "memory"
        and args.memory_command == "rebuild"
        and args.apply
        and not (args.actor and args.reason)
    ):
        parser.error("rebuild --apply needs --actor and --reason (a correction is audited)")
    if args.command == "run":
        return _run()
    if args.command == "memory":
        return _memory(args)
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
        redis_settings = (
            load_settings(RedisSettings)
            if settings.immune_memory_enabled and settings.immune_memory_cache_enabled
            else None
        )
    except ConfigurationError as error:
        logging.basicConfig(level=logging.ERROR, format="%(message)s")
        logger.error("%s", error)
        return 2
    configure_logging(settings)
    try:
        asyncio.run(_serve(settings, registry_settings, redis_settings))
    except Exception as error:
        logger.error(
            "immune engine stopped on an unrecoverable error",
            extra={"action": "immune_engine_failed", "error_type": type(error).__name__},
        )
        return 1
    return 0


async def _serve(
    settings: ImmuneServiceSettings,
    registry_settings: RegistrySettings | None,
    redis_settings: RedisSettings | None,
) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(signum, stop.set)
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        if registry_settings is None:
            service = ImmuneService.from_settings(settings, database, redis_settings=redis_settings)
            await service.run(stop)
            return
        async with create_storage(registry_settings) as storage:
            loader = registry_dqn_loader(
                create_registry(database, storage),
                model_name=settings.immune_dqn_model_name,
                expected_version=settings.immune_dqn_model_version,
            )
            service = ImmuneService.from_settings(
                settings, database, dqn_loader=loader, redis_settings=redis_settings
            )
            await service.run(stop)


async def _cluster(
    settings: ClusteringServiceSettings, since: datetime, until: datetime
) -> dict[str, object]:
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        service = ClusterService.from_settings(settings, database)
        return dict((await service.run(window_start=since, window_end=until)).to_json())


def _memory(args: argparse.Namespace) -> int:
    try:
        settings = load_settings(MemoryCommandSettings)
        redis_settings = (
            load_settings(RedisSettings) if settings.immune_memory_cache_enabled else None
        )
    except ConfigurationError as error:
        logging.basicConfig(level=logging.ERROR, format="%(message)s")
        logger.error("%s", error)
        return 2
    # The command's stdout is its JSON result alone; its log lines go to stderr.
    configure_logging(settings, stream=sys.stderr)
    try:
        result = asyncio.run(_memory_command(settings, redis_settings, args))
    except (SQLAlchemyError, OSError, TimeoutError, ValueError, LookupError) as error:
        logger.error(
            "immune memory command failed",
            extra={"action": "memory_command_failed", "error_type": type(error).__name__},
        )
        return 1
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True, default=str) + "\n")
    return 0


async def _memory_command(
    settings: MemoryCommandSettings,
    redis_settings: RedisSettings | None,
    args: argparse.Namespace,
) -> dict[str, Any]:
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        cache = cache_from_settings(settings, redis_settings)
        metrics = ImmuneMetrics()
        store = MemoryStore(
            database,
            cache=cache,
            metrics=metrics,
            retry_seconds=settings.immune_memory_cache_retry_seconds,
        )
        try:
            learner = MemoryLearner(store, settings=settings, metrics=metrics)
            if args.memory_command == "learn":
                return (await learner.run_once()).to_json()
            if args.memory_command == "rebuild":
                operator = (
                    operator_principal(args.actor, settings.response_operators)
                    if args.apply
                    else None
                )
                report = await learner.rebuild(
                    apply=args.apply, operator=operator, reason=args.reason
                )
                return report.to_json()
            return await _show(database, args)
        finally:
            if cache is not None:
                await cache.client.close()


async def _show(database: Database, args: argparse.Namespace) -> dict[str, Any]:
    async with database.session() as session:
        repo = ImmuneMemoryRepository(session)
        if args.threat is not None:
            stored = await repo.fingerprint(args.threat)
            if stored is None:
                raise LookupError("the threat has no fingerprint")
            fingerprint = stored.fingerprint
        else:
            try:
                fingerprint = Fingerprint.of("behavior", 1, str(args.fingerprint))
            except FingerprintError as error:
                raise ValueError(str(error)) from None
        memory = await repo.memory(fingerprint)
        encounters = await repo.encounters(memory_row_id(fingerprint))
        threats = await repo.threats_with(fingerprint)
    return {
        "fingerprint": fingerprint.model_dump(mode="json"),
        "memory": None if memory is None else memory.model_dump(mode="json"),
        "threats": [str(threat) for threat in threats],
        "encounters": [
            {
                "id": str(row.id),
                "threat_id": str(row.threat_id),
                "sequence": row.sequence,
                "memory_revision": row.memory_revision,
                "classification": row.classification,
                "threat_status": row.threat_status,
                "severity": row.severity,
                "response_id": None if row.response_id is None else str(row.response_id),
                "action": row.action,
                "action_outcome": row.action_outcome,
                "action_success": row.action_success,
                "created_at": row.created_at.isoformat(),
            }
            for row in encounters
        ],
    }


if __name__ == "__main__":
    sys.exit(main())
