"""Whether stored telemetry can support a training request, measured before it is queued.

The counts apply the same rules as ``ml.training.split.split_vectors``: a vector belongs to
a partition by its window end and only if its source event was received (``known_at``)
before that partition's cutoff, with an embargo gap between partitions. A bulk-replayed
dataset fails here, visibly: its rows are all received after the cutoffs.
"""

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import Integer, and_, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from packages.control.contracts import NoveltyLearnParams, TrainParams
from packages.database.models import FeatureVectorRecord, SecurityEventRecord

WEEKDAYS = 7
HOURS = 24
MIN_TRAIN_ROWS = 1_000
"""Below this the model can be fitted, but its thresholds are not trustworthy."""
MIN_BASELINE_VECTORS = 200
"""``ml.training.novelty_baseline.MIN_VECTORS``."""


async def data_range(session: AsyncSession) -> dict[str, Any]:
    """The stored feature vectors' window-end and receipt ranges, and their volume."""
    vector = FeatureVectorRecord
    row = (
        await session.execute(
            select(
                func.count(),
                func.min(vector.window_end),
                func.max(vector.window_end),
                func.min(SecurityEventRecord.received_at),
                func.max(SecurityEventRecord.received_at),
                func.count(func.distinct(vector.host_id)),
            ).join(SecurityEventRecord, SecurityEventRecord.event_id == vector.event_id)
        )
    ).one()
    schemas = (
        await session.execute(
            select(vector.feature_schema_version, func.count()).group_by(
                vector.feature_schema_version
            )
        )
    ).all()
    total, first, last, first_known, last_known, hosts = row
    return {
        "vectors": int(total or 0),
        "first_window_end": _iso(first),
        "last_window_end": _iso(last),
        "first_received_at": _iso(first_known),
        "last_received_at": _iso(last_known),
        "hosts": int(hosts or 0),
        "feature_schemas": {str(name): int(count) for name, count in schemas},
    }


async def training_readiness(session: AsyncSession, plan: TrainParams) -> dict[str, Any]:
    """Partition sizes, late rows, calendar coverage and a verdict for ``plan``."""
    gap = timedelta(seconds=plan.embargo_seconds)
    vector = FeatureVectorRecord
    received = SecurityEventRecord.received_at
    bounds = {
        "train": (plan.since, plan.train_until),
        "validation": (plan.train_until + gap, plan.validation_until),
        "test": (plan.validation_until + gap, plan.test_until),
    }
    columns = []
    for start, end in bounds.values():
        in_window = and_(vector.window_end >= start, vector.window_end < end)
        columns.append(func.count().filter(in_window, received < end))
        columns.append(func.count().filter(in_window, received >= end))
    train_start, train_end = bounds["train"]
    in_train = and_(
        vector.window_end >= train_start, vector.window_end < train_end, received < train_end
    )
    columns += [
        func.count(func.distinct(cast(vector.features["day_of_week"].astext, Integer))).filter(
            in_train
        ),
        func.count(func.distinct(cast(vector.features["hour_of_day"].astext, Integer))).filter(
            in_train
        ),
        func.count(func.distinct(vector.host_id)).filter(in_train),
    ]
    row = (
        await session.execute(
            select(*columns)
            .select_from(vector)
            .join(SecurityEventRecord, SecurityEventRecord.event_id == vector.event_id)
            .where(vector.window_end >= plan.since, vector.window_end < plan.test_until)
        )
    ).one()
    values = [int(value or 0) for value in row]
    partitions = {
        name: {"rows": values[2 * index], "known_too_late": values[2 * index + 1]}
        for index, name in enumerate(bounds)
    }
    weekdays, hours, hosts = values[6:9]
    coverage_complete = weekdays == WEEKDAYS and hours == HOURS
    problems: list[str] = []
    warnings: list[str] = []
    if partitions["train"]["rows"] < 2:
        problems.append("training partition has fewer than 2 vectors")
    if partitions["validation"]["rows"] == 0:
        problems.append("validation partition is empty")
    if partitions["test"]["rows"] == 0:
        problems.append("test partition is empty")
    if plan.require_calendar_coverage and not coverage_complete:
        problems.append(
            f"training covers {weekdays}/7 weekdays and {hours}/24 hours; collect a full week "
            "or turn calendar coverage off deliberately"
        )
    late = sum(partition["known_too_late"] for partition in partitions.values())
    if late:
        warnings.append(
            f"{late} vectors were received after their partition's cutoff and are excluded "
            "(typical of a bulk replay of historical data)"
        )
    if 2 <= partitions["train"]["rows"] < MIN_TRAIN_ROWS:
        warnings.append(f"fewer than {MIN_TRAIN_ROWS} training vectors; thresholds will be noisy")
    if not plan.require_calendar_coverage and not coverage_complete:
        warnings.append("calendar coverage is off: unseen weekdays/hours may score as anomalous")
    return {
        "partitions": partitions,
        "bounds": {name: [_iso(start), _iso(end)] for name, (start, end) in bounds.items()},
        "calendar": {"weekdays": weekdays, "hours": hours, "complete": coverage_complete},
        "hosts": hosts,
        "ready": not problems,
        "problems": problems,
        "warnings": warnings,
    }


async def baseline_readiness(session: AsyncSession, params: NoveltyLearnParams) -> dict[str, Any]:
    """Vectors available for a benign baseline over ``[since, until)``."""
    vector = FeatureVectorRecord
    in_window = and_(vector.window_end >= params.since, vector.window_end < params.until)
    row = (
        await session.execute(
            select(func.count(), func.count(func.distinct(vector.host_id))).where(in_window)
        )
    ).one()
    schemas = (
        await session.execute(
            select(vector.feature_schema_version, func.count())
            .where(in_window)
            .group_by(vector.feature_schema_version)
        )
    ).all()
    total, hosts = int(row[0] or 0), int(row[1] or 0)
    by_schema = {str(name): int(count) for name, count in schemas}
    problems: list[str] = []
    if by_schema.get("3.0", 0) < MIN_BASELINE_VECTORS:
        problems.append(
            f"a baseline needs at least {MIN_BASELINE_VECTORS} feature set 3.0 vectors; "
            f"this period has {by_schema.get('3.0', 0)} (set FEATURE_GENERATOR_FEATURE_SET=3.0)"
        )
    return {
        "vectors": total,
        "hosts": hosts,
        "feature_schemas": by_schema,
        "ready": not problems,
        "problems": problems,
        "warnings": [
            "the baseline is only as good as the period is clean: choose one without attacks"
        ],
    }


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None
