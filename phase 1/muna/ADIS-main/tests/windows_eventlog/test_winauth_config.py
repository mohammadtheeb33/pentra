from pathlib import Path

import pytest
from pydantic import ValidationError

from adis.collectors.windows_auth.config import AuthCollectorConfig, load_auth_config

REPO_CONFIG = Path(__file__).resolve().parents[2] / "config" / "windows_auth.toml"


def test_shipped_config_file_matches_the_built_in_defaults():
    assert load_auth_config(REPO_CONFIG) == AuthCollectorConfig()


def test_defaults():
    config = load_auth_config(None)

    assert config.channel == "Security"
    assert config.filters.event_ids == [4624, 4625, 4634, 4648, 4740]
    assert config.filters.exclude_logon_types == [5]
    assert config.initial_backfill_minutes == 0
    assert config.activity.enabled is True
    assert config.privacy.include_user_sid is False
    assert config.privacy.redact_unknown_account_names is True
    assert config.state_file == Path(".adis/windows_auth_state.json")


@pytest.mark.parametrize(
    "text",
    [
        "[filters]\nevent_ids = [4672]",
        "unknown = 1",
        "[activity]\nthreat_score = true",
        "[privacy]\nsend_passwords = true",
    ],
    ids=["unsupported-event-id", "unknown-key", "unknown-activity-key", "unknown-privacy-key"],
)
def test_invalid_configuration_is_rejected(tmp_path, text):
    path = tmp_path / "auth.toml"
    path.write_text(text, encoding="utf-8")

    with pytest.raises(ValidationError):
        load_auth_config(path)
