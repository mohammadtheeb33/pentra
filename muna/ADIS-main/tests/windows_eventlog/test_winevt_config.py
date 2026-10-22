from pathlib import Path

import pytest
from pydantic import ValidationError

from adis.collectors.windows_eventlog.config import CollectorConfig, load_config

REPO_CONFIG = Path(__file__).resolve().parents[2] / "config" / "windows_eventlog.toml"


def test_shipped_config_file_matches_the_built_in_defaults():
    assert load_config(REPO_CONFIG) == CollectorConfig()


def test_defaults_read_system_and_application_without_history():
    config = load_config(None)

    assert [channel.name for channel in config.channels] == ["System", "Application"]
    assert config.initial_backfill_minutes == 0
    assert config.require_published is True
    assert config.privacy.include_message is False
    assert config.privacy.include_user_sid is False


def write(tmp_path, text: str) -> Path:
    path = tmp_path / "collector.toml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "text",
    [
        'unknown_setting = 1',
        'gateway_url = "ftp://example.test/x"',
        'poll_interval_seconds = 0',
        '[[channels]]\nname = "System"\nlevels = ["loud"]',
        '[[channels]]\nname = "System"\n[[channels]]\nname = "system"',
        'channels = []',
        '[privacy]\nsend_everything = true',
    ],
    ids=["unknown-key", "bad-url", "zero-interval", "bad-level", "duplicate-channel",
         "no-channels", "unknown-privacy-key"],
)
def test_invalid_configuration_is_rejected(tmp_path, text):
    with pytest.raises(ValidationError):
        load_config(write(tmp_path, text))


def test_file_with_a_utf8_byte_order_mark_is_accepted(tmp_path):
    path = tmp_path / "collector.toml"
    path.write_bytes(b"\xef\xbb\xbfpoll_interval_seconds = 30\n")

    assert load_config(path).poll_interval_seconds == 30


def test_partial_file_keeps_defaults_for_the_rest(tmp_path):
    config = load_config(write(tmp_path, "poll_interval_seconds = 30\n[privacy]\nmax_fields = 8\n"))

    assert config.poll_interval_seconds == 30
    assert config.privacy.max_fields == 8
    assert config.privacy.include_event_data is True
    assert [channel.name for channel in config.channels] == ["System", "Application"]
