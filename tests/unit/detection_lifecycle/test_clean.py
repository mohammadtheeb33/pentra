"""Clean-data selection and its stop conditions (Step 2.12-c, review item 2)."""

import random
from datetime import UTC, datetime, timedelta
from uuid import uuid5

from packages.config import FusionSettings
from packages.detection_lifecycle.clean import (
    CleanLimits,
    CleanSelection,
    Period,
    safety_rules,
    select_clean,
)
from packages.features import EventFeatureVector, FeatureVectorV3
from tests.unit.fusion.test_novelty import NAMESPACE, clean_values

START = datetime(2026, 11, 2, tzinfo=UTC)
END = START + timedelta(days=7)
DANGER = safety_rules(FusionSettings())
LIMITS = CleanLimits(
    max_excluded_share=0.2, max_slot_loss=0.5, max_host_loss=0.5, max_rule_share=0.05
)
SCAN: dict[str, int | float] = {
    "unique_destination_ports_5m": 600,
    "connection_count_5m": 600,
    "bytes_sent_5m": 0,
}


def vector(
    at: datetime, host: str = "sensor", overrides: dict[str, int | float] | None = None
) -> EventFeatureVector:
    rng = random.Random(f"{host}/{at.isoformat()}")
    values = clean_values(rng) | {"bytes_received_5m": 0} | (overrides or {})
    return EventFeatureVector.from_vector(
        uuid5(NAMESPACE, f"clean/{host}/{at.isoformat()}"),
        FeatureVectorV3(
            host_id=host,
            as_of=at,
            known_at=at,
            hour_of_day=at.hour,
            day_of_week=at.weekday(),
            **values,  # type: ignore[arg-type]
        ),
    )


def week(per_hour: int = 2, host: str = "sensor") -> list[EventFeatureVector]:
    """Every hour of a week, ``per_hour`` vectors each."""
    return [
        vector(START + timedelta(hours=hour, minutes=minute * 60 // per_hour), host)
        for hour in range(7 * 24)
        for minute in range(per_hour)
    ]


def select(vectors: list[EventFeatureVector], **changes: object) -> CleanSelection:
    arguments: dict[str, object] = {
        "train": (START, END),
        "declared": [],
        "exclusions": [],
        "threats": [],
        "danger": DANGER,
        "vouched_hosts": ["sensor"],
        "limits": LIMITS,
        "incomplete": {},
        "features": ["connection_count_1m"],
    }
    return select_clean(vectors, **(arguments | changes))  # type: ignore[arg-type]


def test_clean_week_is_kept_and_representative() -> None:
    selection = select(week(), review=[{"hour": "x", "max_score": 0.99}])
    assert len(selection.kept) == 7 * 24 * 2
    assert selection.representative
    assert selection.report["review_list"] == [{"hour": "x", "max_score": 0.99}]
    assert selection.report["excluded"] == 0


def test_a_safety_rule_excludes_and_is_counted_by_rule() -> None:
    vectors = week()
    vectors[5] = vector(vectors[5].window_end, overrides=SCAN)
    selection = select(vectors)
    assert vectors[5] not in selection.kept
    assert selection.report["by_rule"] == {"PORT_SCAN": 1}
    assert selection.representative


def test_one_rule_excluding_a_large_share_stops_training() -> None:
    vectors = [
        vector(v.window_end, overrides=SCAN) if index % 10 == 0 else v
        for index, v in enumerate(week())
    ]
    selection = select(vectors)
    codes = {stop["code"] for stop in selection.stops}
    assert "RULE_SHARE" in codes


def test_operator_and_threat_periods_exclude_only_their_host_and_time() -> None:
    vectors = week(host="sensor") + week(host="server")
    day = Period(START + timedelta(hours=10), START + timedelta(hours=11), host_id="server")
    threat = Period(START + timedelta(hours=30), START + timedelta(hours=31), host_id="server")
    selection = select(vectors, exclusions=[day], threats=[threat])
    report = selection.report
    assert report["by_reason"] == {"operator_exclusion": 2, "confirmed_threat": 2}
    assert len(selection.kept) == len(vectors) - 4


def test_vectors_outside_declared_periods_are_excluded() -> None:
    declared = [Period(START, START + timedelta(days=6))]
    selection = select(week(), declared=declared)
    report = selection.report
    assert report["by_reason"] == {"outside_declared_period": 48}
    assert {stop["code"] for stop in selection.stops} == {"SLOT_LOSS"}


def test_too_much_excluded_stops_training() -> None:
    declared = [Period(START, START + timedelta(days=5))]
    selection = select(week(), declared=declared)
    codes = {stop["code"] for stop in selection.stops}
    assert {"EXCLUDED_SHARE", "SLOT_LOSS"} <= codes


def test_an_uncovered_slot_of_the_week_stops_training() -> None:
    vectors = [v for v in week() if not (v.window_end.weekday() == 3 and v.window_end.hour == 4)]
    selection = select(vectors)
    stops = {stop["code"]: stop for stop in selection.stops}
    assert stops["SLOT_UNCOVERED"]["slots"] == ["3:04"]


def test_a_vouched_host_losing_most_of_its_data_stops_training() -> None:
    vectors = week(host="sensor") + week(per_hour=1, host="server")
    gone = Period(START, START + timedelta(days=5), host_id="server")
    selection = select(
        vectors,
        exclusions=[gone],
        vouched_hosts=["sensor", "server"],
        limits=CleanLimits(0.9, 0.9, 0.5, 0.05),
    )
    stops = {stop["code"]: stop for stop in selection.stops}
    assert stops["HOST_LOSS"]["hosts"] == ["server"]


def test_incomplete_vectors_count_as_excluded() -> None:
    selection = select(week(), incomplete={(0, 0, "sensor"): 5})
    report = selection.report
    assert report["by_reason"] == {"state_incomplete": 5}
    assert report["vectors"] == 7 * 24 * 2 + 5
    slot = next(row for row in report["slots"] if row["weekday"] == 0 and row["hour"] == 0)
    assert slot == {"weekday": 0, "hour": 0, "total": 7, "kept": 2}


def test_validation_rows_are_filtered_but_do_not_decide_stops() -> None:
    later = [vector(END + timedelta(hours=hour), overrides=SCAN) for hour in range(30)]
    selection = select(week() + later)
    assert selection.representative
    assert selection.report["all_partitions"] == {"loaded": 366, "kept": 336}
