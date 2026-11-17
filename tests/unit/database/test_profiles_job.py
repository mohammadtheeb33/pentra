"""The ``build_profiles`` job: its parameters and which day is closed (Step 2.20-d)."""

from datetime import UTC, date, datetime
from uuid import uuid4

import pytest

from packages.config import Environment, ProfileSettings
from packages.control.contracts import NETWORK_JOBS, PARAMS, BuildProfilesParams, parse_params
from packages.database.profiles import closed_day


def test_the_job_names_one_network_and_one_day() -> None:
    network = uuid4()
    assert PARAMS["build_profiles"] is BuildProfilesParams
    assert "build_profiles" in NETWORK_JOBS  # an administrator of the workspace asks for it
    parsed = parse_params("build_profiles", {"network_id": str(network), "day": "2026-11-16"})
    assert parsed == BuildProfilesParams(network_id=network, day=date(2026, 11, 16))
    with pytest.raises(ValueError, match="validation"):
        parse_params("build_profiles", {"network_id": str(network)})
    with pytest.raises(ValueError, match="validation"):
        parse_params("build_profiles", {"network_id": str(network), "day": "2026-11-16", "x": 1})


def test_a_day_is_closed_once_its_receipt_grace_is_over() -> None:
    assert closed_day(datetime(2026, 11, 17, 0, 29, tzinfo=UTC)) == date(2026, 11, 15)
    assert closed_day(datetime(2026, 11, 17, 0, 30, tzinfo=UTC)) == date(2026, 11, 16)


def test_the_schedule_is_on_and_checks_every_ten_minutes() -> None:
    settings = ProfileSettings.model_validate({"app_env": Environment.TEST})
    assert settings.profiles_schedule_enabled
    assert settings.profiles_schedule_interval_seconds == 600
