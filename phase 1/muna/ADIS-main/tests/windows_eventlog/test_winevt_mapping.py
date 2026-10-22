"""Mapping parsed fixture events to SecurityEvent payloads, including the privacy rules."""

import json
from uuid import UUID

import pytest

from adis.collectors.windows_eventlog.config import PrivacyConfig
from adis.collectors.windows_eventlog.mapping import (
    REDACTED,
    event_uid_for,
    level_name,
    redact,
    to_security_event,
)
from adis.collectors.windows_eventlog.parser import parse_event_xml
from adis.common.schema import SecurityEvent

from .conftest import FIXTURES, fixture_xml

ALL_FIXTURES = sorted(
    path.stem for path in FIXTURES.glob("*.xml") if not path.stem.startswith("security_")
)


def payload_for(name: str, privacy: PrivacyConfig | None = None, message: str | None = None):
    event = parse_event_xml(fixture_xml(name))
    return to_security_event(event, privacy or PrivacyConfig(), message)


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_every_fixture_becomes_a_valid_system_logs_event(name):
    payload = payload_for(name)

    event = SecurityEvent.model_validate(payload)
    assert event.category.value == "system_logs"
    assert event.source == "windows_eventlog"
    assert event.hostname == "win-lab-01"


def test_service_install_payload():
    payload = payload_for("system_7045_service_installed")

    assert payload["event_type"] == "service_installed"
    assert payload["severity"] == "informational"
    assert payload["timestamp"] == "2026-10-09T21:20:11.483671Z"
    assert payload["metadata"] == {
        "windows_event_id": 7045,
        "windows_record_id": 5120,
        "windows_channel": "System",
        "windows_provider": "Service Control Manager",
        "windows_level": 4,
        "windows_level_name": "information",
        "windows_event_qualifiers": 16384,
        "windows_event_version": 0,
        "windows_task": 0,
        "windows_opcode": 0,
        "windows_keywords": "0x8080000000000000",
        "windows_process_id": 812,
        "event_data": {
            "ServiceName": "ADIS Lab Test Service",
            "ImagePath": r"C:\Program Files\AdisLab\lab-service.exe",
            "ServiceType": "user mode service",
            "StartType": "demand start",
            "AccountName": "LocalSystem",
        },
    }
    assert "username" not in payload


def test_windows_event_id_is_kept_apart_from_event_uid():
    payload = payload_for("system_7045_service_installed")

    assert payload["metadata"]["windows_event_id"] == 7045
    assert UUID(payload["event_uid"]).version == 5


def test_event_uid_is_stable_and_unique_per_event():
    first = parse_event_xml(fixture_xml("system_7045_service_installed"))
    same = parse_event_xml(fixture_xml("system_7045_service_installed"))
    other = parse_event_xml(fixture_xml("system_7036_service_state_changed"))

    assert event_uid_for(first) == event_uid_for(same)
    assert event_uid_for(first) != event_uid_for(other)


@pytest.mark.parametrize(
    ("name", "event_type", "severity"),
    [
        ("system_41_kernel_power", "unexpected_reboot", "critical"),
        ("system_6008_unexpected_shutdown", "unexpected_shutdown", "high"),
        ("system_10016_dcom", "windows_event_10016", "medium"),
        ("system_104_log_cleared", "event_log_cleared", "informational"),
        ("application_1000_application_crash", "application_crash", "high"),
        ("application_11707_software_installed", "software_installed", "informational"),
        ("application_warning_with_secrets", "windows_event_3001", "medium"),
    ],
)
def test_event_type_and_severity(name, event_type, severity):
    payload = payload_for(name)

    assert payload["event_type"] == event_type
    assert payload["severity"] == severity


@pytest.mark.parametrize(
    ("level", "name"),
    [
        (0, "information"),
        (1, "critical"),
        (2, "error"),
        (3, "warning"),
        (4, "information"),
        (5, "verbose"),
        (16, "information"),
    ],
)
def test_level_names(level, name):
    assert level_name(level) == name


def test_unnamed_data_fields_are_numbered():
    fields = payload_for("system_6008_unexpected_shutdown")["metadata"]["event_data"]

    assert fields == {
        "data_1": "11:58:12 PM",
        "data_2": "\u200e10/\u200e8/\u200e2026",  # Windows inserts left-to-right marks
        "data_5": "15532",
    }


def test_well_known_service_account_becomes_username():
    assert payload_for("system_41_kernel_power")["username"] == "NT AUTHORITY\\SYSTEM"


def test_personal_sid_is_not_sent_by_default():
    payload = payload_for("system_7045_service_installed")

    assert "S-1-5-21" not in json.dumps(payload)


def test_personal_sid_can_be_enabled():
    payload = payload_for("system_7045_service_installed", PrivacyConfig(include_user_sid=True))

    assert payload["metadata"]["windows_user_sid"].startswith("S-1-5-21-")


def test_secrets_never_leave_the_computer():
    payload = payload_for("application_warning_with_secrets")
    text = json.dumps(payload)

    assert "FIXTURE-PASSWORD-VALUE" not in text
    assert "FIXTURE-TOKEN-VALUE" not in text
    assert "eyJhbGciOiJIUzI1NiJ9" not in text
    fields = payload["metadata"]["event_data"]
    assert "Password" not in fields
    assert fields["Details"] == f"retry failed: token={REDACTED} user=lab.user01"
    assert fields["Header"] == f"Authorization: Bearer {REDACTED}"
    assert payload["metadata"]["event_data_omitted"] == ["Password"]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("password=hunter2 next", f"password={REDACTED} next"),
        ('api_key: "abc def"', f"api_key: {REDACTED}"),
        ("Basic dXNlcjpwYXNzd29yZA==", f"Basic {REDACTED}"),
        ("token eyJhbGciOiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl end", f"token {REDACTED} end"),
        ("Service started normally", "Service started normally"),
    ],
)
def test_redaction(text, expected):
    assert redact(text) == expected


def test_event_data_can_be_turned_off():
    payload = payload_for("system_7045_service_installed", PrivacyConfig(include_event_data=False))

    assert "event_data" not in payload["metadata"]


def test_configured_fields_are_dropped():
    privacy = PrivacyConfig(drop_event_data_fields=["ImagePath"])

    payload = payload_for("system_7045_service_installed", privacy)

    assert "ImagePath" not in payload["metadata"]["event_data"]
    assert payload["metadata"]["event_data_omitted"] == ["ImagePath"]


def test_values_are_truncated_and_field_count_is_capped():
    privacy = PrivacyConfig(max_field_length=16, max_fields=2)

    payload = payload_for("application_1000_application_crash", privacy)

    fields = payload["metadata"]["event_data"]
    assert list(fields) == ["AppName", "AppVersion"]
    assert all(len(value) <= 16 for value in fields.values())
    assert "AppPath" in payload["metadata"]["event_data_omitted"]


def test_message_is_left_out_unless_enabled():
    message = "The service was installed. password=hunter2"

    default = payload_for("system_7045_service_installed", message=message)
    assert "message" not in default["metadata"]
    enabled = payload_for(
        "system_7045_service_installed", PrivacyConfig(include_message=True), message
    )
    assert enabled["metadata"]["message"] == f"The service was installed. password={REDACTED}"
