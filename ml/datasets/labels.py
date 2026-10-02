"""Import ground-truth labels: python -m ml.datasets.labels LABELS.jsonl --labelled-by NAME.

Each line is an ``EventLabel`` (event id, host, ``malicious``/``benign``, scenario, source
and source reference), for example the ``labels.jsonl`` of ``ml.datasets.lab_scenarios``
or analyst verdicts exported to the same format. The import is all or nothing: every
event must already be stored under the stated host, and a label that disagrees with an
existing one is refused. Labels only ever enter through this operator command, never
through telemetry.

Exit codes: 0 imported, 2 error (nothing written).
"""

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from packages.calibration import EventLabel
from packages.config import (
    AppSettings,
    ConfigurationError,
    DatabaseSettings,
    load_settings,
)
from packages.database import Database
from packages.database.repositories import LabelImportError, LabelImportResult, LabelRepository
from packages.observability import configure_logging

logger = logging.getLogger("adis.labels")


class LabelSettings(AppSettings, DatabaseSettings):
    """The label import needs the database only."""


def read_labels(path: Path) -> list[EventLabel]:
    """Parse a JSONL file of labels.

    Raises:
        ValueError: A line is not a valid label (the message names the line, not its value).
    """
    labels: list[EventLabel] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            labels.append(EventLabel.model_validate(json.loads(line)))
        except (ValidationError, json.JSONDecodeError):
            raise ValueError(f"line {number} is not a valid label") from None
    return labels


async def import_labels(
    database: Database, labels: Sequence[EventLabel], *, labelled_by: str
) -> LabelImportResult:
    """Import ``labels`` in one transaction (all or nothing)."""
    async with database.transaction() as session:
        return await LabelRepository(session).import_labels(labels, labelled_by=labelled_by)


def main(argv: Sequence[str] | None = None) -> int:
    """Import a labels file; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("labels", type=Path)
    parser.add_argument("--labelled-by", required=True, help="Who vouches for these labels")
    args = parser.parse_args(argv)
    try:
        settings = load_settings(LabelSettings)
        configure_logging(settings)
        labels = read_labels(args.labels)

        async def run() -> LabelImportResult:
            async with Database.from_settings(settings, application_name="adis-labels") as db:
                return await import_labels(db, labels, labelled_by=args.labelled_by)

        result = asyncio.run(run())
    except (ConfigurationError, LabelImportError, SQLAlchemyError, ValueError, OSError) as error:
        logger.error(
            "label import failed; nothing was written",
            extra={
                "action": "labels_import_failed",
                "error_type": type(error).__name__,
                # Only these messages are known to quote no value.
                "reason": str(error) if isinstance(error, LabelImportError | ValueError) else None,
            },
        )
        return 2
    logger.info(
        "labels imported",
        extra={
            "action": "labels_imported",
            "inserted": result.inserted,
            "unchanged": result.unchanged,
            "labelled_by": args.labelled_by,
        },
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
