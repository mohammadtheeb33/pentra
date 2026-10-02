"""Calibrate detection against labelled events: python -m ml.evaluation.calibration --help.

- ``compute --fusion-version V [--environment lab] [--targets targets.json]``: measure
  every response tier on the labelled complete results of V and store a candidate. Prints
  the thresholds, false-positive bounds and recall. ``--since``/``--until`` restrict the
  results (ISO 8601) to one model deployment.
- ``approve ID --actor NAME --reason TEXT``: the explicit step that lets the immune engine
  rely on a candidate (retires the previously approved one).
- ``retire ID``: withdraw a candidate or approved calibration.
- ``list``: the most recent calibrations.

Exit codes: 0 success, 2 error.
"""

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from ml.evaluation.calibration import (
    CalibrationInputError,
    approve_calibration,
    compute_calibration,
    retire_calibration,
)
from packages.calibration import CalibrationTargets
from packages.config import AppSettings, ConfigurationError, DatabaseSettings, load_settings
from packages.database import Database
from packages.database.repositories import CalibrationRepository, CalibrationStateError
from packages.observability import configure_logging

logger = logging.getLogger("adis.calibration")


class CalibrationSettings(AppSettings, DatabaseSettings):
    """The calibration commands need the database only."""


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    compute = commands.add_parser("compute", help="Measure and store a candidate")
    compute.add_argument("--fusion-version", required=True)
    compute.add_argument("--environment", choices=("lab", "staging", "production"), default="lab")
    compute.add_argument("--targets", type=Path, help="CalibrationTargets JSON; defaults if absent")
    compute.add_argument("--since", type=datetime.fromisoformat)
    compute.add_argument("--until", type=datetime.fromisoformat)
    compute.add_argument("--actor", default="adis-calibration")
    approve = commands.add_parser("approve", help="Approve a candidate")
    approve.add_argument("calibration_id", type=UUID)
    approve.add_argument("--actor", required=True)
    approve.add_argument("--reason", required=True)
    retire = commands.add_parser("retire", help="Retire a calibration")
    retire.add_argument("calibration_id", type=UUID)
    commands.add_parser("list", help="The most recent calibrations")
    return parser


async def _run(settings: CalibrationSettings, args: argparse.Namespace) -> object:
    async with Database.from_settings(settings, application_name="adis-calibration") as database:
        if args.command == "compute":
            targets = (
                CalibrationTargets()
                if args.targets is None
                else CalibrationTargets.model_validate_json(args.targets.read_bytes())
            )
            stored = await compute_calibration(
                database,
                fusion_version=args.fusion_version,
                environment=args.environment,
                targets=targets,
                created_by=args.actor,
                since=args.since,
                until=args.until,
            )
            result = stored.result
            return {
                "calibration_id": str(result.id),
                "stored": stored.created,
                "benign": result.benign_count,
                "malicious": result.malicious_count,
                "tiers": {
                    tier: {
                        "threshold": value.threshold,
                        "reason": value.reason,
                        "false_positive_rate_upper": round(value.false_positive_rate_upper, 6),
                        "recall": round(value.recall, 4),
                    }
                    for tier, value in result.tiers.items()
                },
            }
        if args.command == "approve":
            if len(args.reason.strip()) < 10:
                raise ValueError("give a reason of at least 10 characters")
            retired = await approve_calibration(
                database, args.calibration_id, actor=args.actor, reason=args.reason
            )
            return {"approved": str(args.calibration_id), "retired": retired and str(retired)}
        if args.command == "retire":
            await retire_calibration(database, args.calibration_id)
            return {"retired": str(args.calibration_id)}
        async with database.session() as session:
            rows = await CalibrationRepository(session).listing()
        return [
            {
                "calibration_id": str(row.id),
                "status": row.status,
                "environment": row.environment,
                "fusion_version": row.fusion_version,
                "benign": row.benign_count,
                "malicious": row.malicious_count,
                "created_at": row.created_at.isoformat(),
            }
            for row in rows
        ]


def main(argv: Sequence[str] | None = None) -> int:
    """Run a subcommand; see the module docstring."""
    args = _parser().parse_args(argv)
    try:
        settings = load_settings(CalibrationSettings)
        configure_logging(settings)
        output = asyncio.run(_run(settings, args))
    except (
        ConfigurationError,
        CalibrationInputError,
        CalibrationStateError,
        ValidationError,
        SQLAlchemyError,
        ValueError,
        OSError,
    ) as error:
        logger.error(
            "calibration command failed",
            extra={
                "action": "calibration_failed",
                "command": args.command,
                "error_type": type(error).__name__,
                "reason": str(error)
                if isinstance(error, CalibrationInputError | CalibrationStateError)
                else None,
            },
        )
        return 2
    print(json.dumps(output, indent=2))  # noqa: T201 - the command's result
    return 0


if __name__ == "__main__":
    sys.exit(main())
