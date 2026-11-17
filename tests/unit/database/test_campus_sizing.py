"""The 24-hour sizing rule of the campus pilot (Steps 2.17-6, 2.18): arithmetic only."""

import pytest

from scripts.campus_sizing import Measurement, project


def test_a_day_that_fits_the_disk_is_ok() -> None:
    # 1 event/s for 24 h, 15 KB per stored event, 30 days: 38.9 GB of a 1 TB disk.
    measured = Measurement(24, 86_400, 300, 15_000 * 1_000, 1_000)
    projection = project(measured, retained_days=30, disk_bytes=10**12, share=0.6)
    assert projection.events_per_day == 86_400
    assert projection.mean_events_per_second == 1.0
    assert projection.peak_events_per_second == 5.0
    assert projection.projected_bytes == 86_400 * 15_000 * 30
    assert projection.decision == "ok"


def test_a_day_that_does_not_fit_asks_to_shorten_retention_or_grow_the_disk() -> None:
    # 12 hours measured at 200 events/s: 17.3 M events per day, 15 KB each, 30 days: 7.8 TB.
    measured = Measurement(12, 8_640_000, 15_000, 15_000 * 1_000, 1_000)
    projection = project(measured, retained_days=30, disk_bytes=2 * 10**12, share=0.6)
    assert projection.events_per_day == 17_280_000
    assert projection.decision == "reduce_retention_or_grow_disk"


@pytest.mark.parametrize(
    "measured",
    [Measurement(24, 0, 0, 1_000, 10), Measurement(24, 10, 1, 0, 0), Measurement(0, 10, 1, 1, 1)],
)
def test_nothing_measured_is_refused(measured: Measurement) -> None:
    with pytest.raises(ValueError, match="no "):
        project(measured, retained_days=30, disk_bytes=10**12, share=0.6)
