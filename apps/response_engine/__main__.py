"""Response engine: python -m apps.response_engine {run,list,show,approve,...} --help.

- ``run``: the Phase 4 worker (authoritative decisions to controlled responses).
- ``list [--status S]``, ``show RESPONSE_ID``: responses, with their lineage and audit trail.
- ``approve`` / ``reject`` / ``cancel`` / ``rollback RESPONSE_ID --actor NAME --reason TEXT``:
  operator decisions (``RESPONSE_OPERATORS`` gives each actor a role). Commands only record
  decisions; the worker performs every change, after the safety gate.
- ``ack-alert ALERT_ID --actor NAME``: acknowledge an alert.

Exit codes: 0 success, 1 refused (authorization, state) or failed run, 2 bad configuration.
A command writes its JSON result alone on stdout and its log lines on stderr.
"""

import argparse
import asyncio
import contextlib
import json
import logging
import signal
import sys
from collections.abc import Sequence
from typing import Any
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from apps.response_engine.service import ResponseService
from apps.response_engine.settings import ResponseEngineServiceSettings, config_version
from packages.config import ConfigurationError, load_settings
from packages.database import Database
from packages.database.repositories import AuditRepository, ResponseRepository
from packages.execution.errors import ResponseError
from packages.execution.operations import OperatorPolicy, ResponseOperations
from packages.observability import configure_logging
from packages.security.authorization import AuthorizationError

logger = logging.getLogger("adis.response_engine")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("run", help="Run the Phase 4 worker")
    listing = commands.add_parser("list", help="The most recent responses")
    listing.add_argument("--status")
    listing.add_argument("--limit", type=int, default=50)
    show = commands.add_parser("show", help="One response, its lineage and audit trail")
    show.add_argument("response_id", type=UUID)
    for name, help_text in (
        ("approve", "Approve a response waiting for a human"),
        ("reject", "Reject a response waiting for a human"),
        ("cancel", "Cancel a response that has not started executing"),
        ("rollback", "Ask the worker to roll back an executed lab action"),
    ):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("response_id", type=UUID)
        command.add_argument("--actor", required=True)
        command.add_argument("--reason", required=True)
    ack = commands.add_parser("ack-alert", help="Acknowledge an open alert")
    ack.add_argument("alert_id", type=UUID)
    ack.add_argument("--actor", required=True)
    return parser


def _response_json(row: Any) -> dict[str, Any]:  # noqa: ANN401 - an ORM row
    return {
        "response_id": str(row.id),
        "decision_id": str(row.decision_id),
        "threat_id": None if row.threat_id is None else str(row.threat_id),
        "host_id": row.host_id,
        "action": row.action_type,
        "status": row.status,
        "status_reason": row.status_reason,
        "approval_mode": row.approval_mode,
        "dry_run": row.dry_run,
        "approved_by": row.approved_by,
        "expires_at": None if row.expires_at is None else row.expires_at.isoformat(),
        "created_at": row.created_at.isoformat(),
        "trace_id": row.trace_id,
    }


async def _command(settings: ResponseEngineServiceSettings, args: argparse.Namespace) -> object:
    async with Database.from_settings(settings, application_name="adis-response-cli") as database:
        if args.command == "list":
            async with database.session() as session:
                rows = await ResponseRepository(session).listing(
                    status=args.status, limit=args.limit
                )
            return [_response_json(row) for row in rows]
        if args.command == "show":
            async with database.session() as session:
                repo = ResponseRepository(session)
                row = await repo.get(args.response_id)
                if row is None:
                    raise ResponseError("no such response")
                lineage = await repo.lineage(row.id)
                trail = await AuditRepository(session).for_response(row.id)
            return {
                **_response_json(row),
                "gate_report": row.gate_report,
                "execution_result": row.execution_result,
                "verification_result": row.verification_result,
                "rollback_metadata": row.rollback_metadata,
                "rollback_result": row.rollback_result,
                "lineage": lineage,
                "audit": [
                    {
                        "seq": entry.seq,
                        "at": entry.occurred_at.isoformat(),
                        "event": entry.event_type,
                        "actor": entry.actor_id,
                        "before": entry.before_state,
                        "after": entry.after_state,
                    }
                    for entry in trail
                ],
            }
        operations = ResponseOperations(
            database,
            OperatorPolicy(
                roles=dict(settings.response_operators), config_version=config_version(settings)
            ),
        )
        if args.command == "ack-alert":
            result = await operations.acknowledge_alert(args.alert_id, actor=args.actor)
        else:
            command = {
                "approve": operations.approve,
                "reject": operations.reject,
                "cancel": operations.cancel,
                "rollback": operations.request_rollback,
            }[args.command]
            result = await command(args.response_id, actor=args.actor, reason=args.reason)
        return {"id": str(result.resource_id), "status": result.status}


async def _serve(settings: ResponseEngineServiceSettings) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(signum, stop.set)
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        await ResponseService.from_settings(settings, database).run(stop)


def main(argv: Sequence[str] | None = None) -> int:
    """Run a command; see the module documentation for exit codes."""
    args = _parser().parse_args(argv)
    try:
        settings = load_settings(ResponseEngineServiceSettings)
    except ConfigurationError as error:
        logging.basicConfig(level=logging.ERROR, format="%(message)s")
        logger.error("%s", error)
        return 2
    # The worker logs to stdout like every service. A command's stdout is its JSON result
    # alone, so it can be piped (jq, scripts); its log lines go to stderr.
    configure_logging(settings, stream=None if args.command == "run" else sys.stderr)
    if args.command == "run":
        try:
            asyncio.run(_serve(settings))
        except Exception as error:
            logger.error(
                "response engine stopped on an unrecoverable error",
                extra={"action": "response_engine_failed", "error_type": type(error).__name__},
            )
            return 1
        return 0
    try:
        output = asyncio.run(_command(settings, args))
    except (AuthorizationError, ResponseError, SQLAlchemyError) as error:
        logger.error(
            "response command refused",
            extra={
                "action": "response_command_failed",
                "command": args.command,
                "error_type": type(error).__name__,
                "reason": str(error) if not isinstance(error, SQLAlchemyError) else None,
            },
        )
        return 1
    print(json.dumps(output, indent=2, default=str))  # noqa: T201 - the command's result
    return 0


if __name__ == "__main__":
    sys.exit(main())
