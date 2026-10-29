"""Learn or check a novelty baseline from stored vectors: python -m ml.training.novelty_baseline.

``learn`` reads the feature vectors of a period the operator declares clean (no known
attack, ordinary operations) and writes a :class:`~packages.fusion.novelty.NoveltyBaseline`
with its SHA-256. Vectors are split into the reference and calibration halves by their id,
so both halves cover the whole period.

``check`` measures drift: the share of a recent period's vectors on which the active
baseline's novelty fires, against the baseline's medium budget. On clean traffic the ratio
is about 1; a sustained ratio well above 1 without an incident means the network changed
and a new baseline should be learned from a recent clean period.

Nothing here activates a baseline. The operator approves one by setting
``FUSION_ALGORITHM=weighted-mean-v5``, ``FUSION_NOVELTY_BASELINE_PATH`` and
``FUSION_NOVELTY_BASELINE_SHA256`` and restarting fusion; any other file content refuses
to start.
"""

import argparse
import asyncio
import json
import logging
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from sqlalchemy.exc import SQLAlchemyError

from ml.datasets.features import DatabaseFeatureSource, FeatureSource
from packages.config import AppSettings, ConfigurationError, DatabaseSettings, load_settings
from packages.database import Database
from packages.features import FEATURE_SET_V3, EventFeatureVector
from packages.fusion.errors import NoveltyBaselineError
from packages.fusion.novelty import NoveltyBaseline, NoveltyPolicy, assess_novelty, fit_baseline

logger = logging.getLogger("adis.training.novelty")
DEFAULT_BUDGETS = (0.01, 0.001, 0.0001)
MIN_VECTORS = 200


class NoveltySettings(AppSettings, DatabaseSettings):
    """Reading stored vectors needs the database only."""


def split_halves(
    vectors: Sequence[EventFeatureVector],
) -> tuple[list[EventFeatureVector], list[EventFeatureVector]]:
    """Reference and calibration halves by vector id parity (stable, period-wide)."""
    reference = [v for v in vectors if v.id.int % 2 == 0]
    calibration = [v for v in vectors if v.id.int % 2 == 1]
    return reference, calibration


async def learn(
    source: FeatureSource,
    *,
    since: datetime,
    until: datetime,
    feature_set_version: str,
    budgets: tuple[float, float, float] = DEFAULT_BUDGETS,
    created_at: datetime | None = None,
) -> NoveltyBaseline:
    """The baseline of the clean period ``[since, until)``.

    Raises:
        ValueError: Fewer than :data:`MIN_VECTORS` vectors in either half.
    """
    vectors = await source.load(
        since=since, until=until, feature_schema_version=feature_set_version
    )
    reference, calibration = split_halves(vectors)
    if min(len(reference), len(calibration)) < MIN_VECTORS:
        raise ValueError(f"each half needs at least {MIN_VECTORS} vectors; widen the period")
    return await asyncio.to_thread(
        fit_baseline,
        feature_set_version,
        [v.features for v in reference],
        [v.features for v in calibration],
        budgets=budgets,
        period_start=since,
        period_end=until,
        created_at=created_at or datetime.now(UTC),
    )


async def check(
    source: FeatureSource, baseline: NoveltyBaseline, *, since: datetime, until: datetime
) -> dict[str, Any]:
    """Drift of ``[since, until)`` against ``baseline``: fired share over its medium budget."""
    vectors = await source.load(
        since=since, until=until, feature_schema_version=baseline.feature_set_version
    )
    if not vectors:
        raise ValueError("no vectors of the baseline's feature set in the period")
    policy = NoveltyPolicy.of(baseline, medium=0.5, high=0.7, critical=0.9)
    fired: dict[str, int] = {}
    count = 0
    for vector in vectors:
        assessment = assess_novelty(policy, baseline, vector.features)
        if assessment.score > 0:
            count += 1
            feature = assessment.top[0].feature
            fired[feature] = fired.get(feature, 0) + 1
    share = count / len(vectors)
    return {
        "baseline_sha256": baseline.sha256,
        "since": since.isoformat(),
        "until": until.isoformat(),
        "vectors": len(vectors),
        "fired": count,
        "fired_share": share,
        "medium_budget": baseline.budgets[0],
        "drift_ratio": share / baseline.budgets[0],
        "baseline_age_days": (until - baseline.created_at).total_seconds() / 86_400,
        "fired_by_strongest_feature": dict(sorted(fired.items(), key=lambda kv: -kv[1])),
    }


def _aware(text: str) -> datetime:
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise argparse.ArgumentTypeError("times need an explicit UTC offset")
    return value


def _write_new(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as output:
        output.write(text)


def main(argv: Sequence[str] | None = None) -> int:
    """Command line entry point."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    learning = commands.add_parser("learn", help="learn a baseline from a clean period")
    learning.add_argument("--out", type=Path, required=True, help="new JSON path, never replaced")
    learning.add_argument("--feature-set", default=FEATURE_SET_V3)
    learning.add_argument(
        "--budgets",
        type=float,
        nargs=3,
        default=DEFAULT_BUDGETS,
        metavar=("MEDIUM", "HIGH", "CRIT"),
    )
    checking = commands.add_parser("check", help="measure drift against a baseline")
    checking.add_argument("--baseline", type=Path, required=True)
    checking.add_argument("--report", type=Path, required=True, help="new JSON path")
    for command in (learning, checking):
        command.add_argument("--since", type=_aware, required=True)
        command.add_argument("--until", type=_aware, required=True)
        command.add_argument("--max-vectors", type=int, default=1_000_000)
    args = parser.parse_args(argv)
    try:
        settings = load_settings(NoveltySettings)
        asyncio.run(_run(settings, args))
    except (
        ConfigurationError,
        ValidationError,
        NoveltyBaselineError,
        ValueError,
        OSError,
        SQLAlchemyError,
    ) as error:
        logger.error(
            "novelty baseline command failed",
            extra={"action": f"novelty_{args.command}_failed", "error_type": type(error).__name__},
        )
        return 2
    return 0


async def _run(settings: NoveltySettings, args: argparse.Namespace) -> None:
    async with Database.from_settings(settings, application_name=settings.app_name) as database:
        source = DatabaseFeatureSource(database, max_vectors=args.max_vectors)
        if args.command == "learn":
            baseline = await learn(
                source,
                since=args.since,
                until=args.until,
                feature_set_version=args.feature_set,
                budgets=tuple(args.budgets),
            )
            await asyncio.to_thread(_write_new, args.out, baseline.model_dump_json(indent=2) + "\n")
            logger.info(
                "novelty baseline learned; approve it by pinning its SHA-256",
                extra={
                    "action": "novelty_baseline_learned",
                    "baseline_sha256": baseline.sha256,
                    "reference_rows": baseline.reference_rows,
                    "calibration_rows": baseline.calibration_rows,
                    "thresholds": list(baseline.thresholds),
                },
            )
            return
        baseline = NoveltyBaseline.model_validate_json(args.baseline.read_bytes())
        report = await check(source, baseline, since=args.since, until=args.until)
        await asyncio.to_thread(_write_new, args.report, json.dumps(report, indent=2) + "\n")
        logger.info(
            "novelty drift measured",
            extra={
                "action": "novelty_drift_checked",
                "baseline_sha256": baseline.sha256,
                "drift_ratio": report["drift_ratio"],
                "fired_share": report["fired_share"],
            },
        )


if __name__ == "__main__":
    sys.exit(main())
