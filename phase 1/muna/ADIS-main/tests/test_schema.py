"""Unit tests for the schema helpers and normalization, without HTTP."""

from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from pydantic import ValidationError

from adis.common.config import Settings
from adis.common.normalize import EventPolicyError, normalize_event
from adis.common.schema import NormalizedSecurityEvent, SecurityEvent
from adis.common.schema.metadata import is_secret_key, nesting_depth


@pytest.mark.parametrize(
    "key",
    [
        "password",
        "Password",
        "user_password",
        "passwd",
        "pwd",
        "api_key",
        "X-Api-Key",
        "client_secret",
        "token",
        "access_token",
        "SessionToken",
        "authorization",
        "cookie",
        "credentials",
        "NTHash",
        "private_key",
    ],
)
def test_secret_like_keys_are_detected(key: str) -> None:
    assert is_secret_key(key)


@pytest.mark.parametrize(
    "key",
    [
        "token_elevation_type",
        "TokenElevationType",
        "elevated_token",
        "authentication_package",
        "auth_method",
        "PasswordLastSet",
        "password_last_set",
        "logon_id",
        "key_length",
        "username",
    ],
)
def test_ordinary_windows_fields_are_not_secrets(key: str) -> None:
    assert not is_secret_key(key)


@pytest.mark.parametrize(
    ("value", "depth"),
    [
        ("scalar", 0),
        ({}, 1),
        ({"a": 1}, 1),
        ({"a": {"b": 1}}, 2),
        ({"a": [{"b": 1}]}, 3),
        ({"a": [1, 2], "b": {"c": {"d": 1}}}, 3),
    ],
)
def test_nesting_depth(value: object, depth: int) -> None:
    assert nesting_depth(value) == depth


def test_normalize_assigns_a_uuid4_when_event_uid_is_missing(valid_event: dict) -> None:
    event = SecurityEvent.model_validate(valid_event)

    normalized = normalize_event(event, Settings(_env_file=None))

    assert isinstance(normalized, NormalizedSecurityEvent)
    assert normalized.event_uid.version == 4


def test_normalize_keeps_a_supplied_event_uid(valid_event: dict) -> None:
    uid = "6f1c2a52-9a8e-4c1b-8a4e-2f0d8b7e5c31"
    event = SecurityEvent.model_validate({**valid_event, "event_uid": uid})

    assert normalize_event(event, Settings(_env_file=None)).event_uid == UUID(uid)


def test_normalize_rejects_timestamps_beyond_the_allowed_skew(valid_event: dict) -> None:
    event = SecurityEvent.model_validate(valid_event)
    long_before_the_event = event.timestamp - timedelta(hours=1)

    with pytest.raises(EventPolicyError) as raised:
        normalize_event(event, Settings(_env_file=None), now=long_before_the_event)

    assert [v.type for v in raised.value.violations] == ["timestamp_in_future"]


def test_normalized_model_requires_event_uid(valid_event: dict) -> None:
    with pytest.raises(ValidationError):
        NormalizedSecurityEvent.model_validate(valid_event)


def test_timestamp_is_stored_as_utc(valid_event: dict) -> None:
    event = SecurityEvent.model_validate({**valid_event, "timestamp": "2026-10-10T00:00:00+03:00"})

    assert event.timestamp == datetime(2026, 10, 9, 21, 0, tzinfo=UTC)
    assert event.timestamp.tzinfo is UTC
