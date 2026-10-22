"""Authentication mapping and activity records, from Security event fixtures (not live data)."""

import json
import logging
from datetime import UTC, datetime
from uuid import UUID

import pytest

from adis.collectors.windows_auth.config import (
    ActivityConfig,
    AuthCollectorConfig,
    AuthFilterConfig,
    AuthPrivacyConfig,
)
from adis.collectors.windows_auth.mapping import (
    ACTIVITY_DESCRIPTION,
    AuthEventMapper,
    SessionTracker,
    account_matches,
    recorded,
)
from adis.collectors.windows_eventlog.parser import parse_event_xml
from adis.common.schema import SecurityEvent

from .conftest import LOCAL_COMPUTER, fixture_xml

SUPPORTED = [
    "security_4624_interactive_logon",
    "security_4624_network_logon",
    "security_4625_wrong_password",
    "security_4625_unknown_account",
    "security_4634_logoff",
    "security_4647_user_logoff",
    "security_4648_explicit_credentials",
    "security_4740_account_locked_out",
]


def mapper(**overrides) -> AuthEventMapper:
    return AuthEventMapper(AuthCollectorConfig(**overrides), local_computer=LOCAL_COMPUTER)


def event(name: str, xml: str | None = None):
    return parse_event_xml(xml or fixture_xml(name))


def payloads(name: str, the_mapper: AuthEventMapper | None = None) -> list[dict]:
    return (the_mapper or mapper()).to_payloads(event(name), None)


def auth(name: str, the_mapper: AuthEventMapper | None = None) -> dict:
    return payloads(name, the_mapper)[0]


@pytest.mark.parametrize("name", SUPPORTED)
def test_every_supported_event_becomes_a_valid_auth_event(name):
    payload = auth(name)

    normalized = SecurityEvent.model_validate(payload)
    assert normalized.category.value == "auth_events"
    assert normalized.source == "windows_security_log"
    assert normalized.hostname == "win-lab-01"
    assert normalized.severity.value == "informational"
    assert payload["metadata"]["windows_channel"] == "Security"


@pytest.mark.parametrize(
    ("name", "event_type"),
    [
        ("security_4624_interactive_logon", "logon_success"),
        ("security_4625_wrong_password", "logon_failure"),
        ("security_4634_logoff", "logoff"),
        ("security_4647_user_logoff", "logoff_requested"),
        ("security_4648_explicit_credentials", "explicit_credential_logon"),
        ("security_4740_account_locked_out", "account_locked_out"),
    ],
)
def test_event_types(name, event_type):
    assert auth(name)["event_type"] == event_type


def test_interactive_logon_fields():
    payload = auth("security_4624_interactive_logon")

    assert payload["username"] == "WIN-LAB-01\\lab.user01"
    assert payload["source_ip"] == "127.0.0.1"
    assert payload["timestamp"] == "2026-10-09T08:01:12.345678Z"
    metadata = payload["metadata"]
    assert metadata["windows_event_id"] == 4624
    assert metadata["windows_record_id"] == 120001
    assert {key: metadata[key] for key in (
        "auth_outcome", "logon_type", "logon_type_name", "logon_id", "linked_logon_id",
        "elevated_token", "logon_process", "authentication_package", "workstation_name",
        "process_name",
    )} == {
        "auth_outcome": "success",
        "logon_type": 2,
        "logon_type_name": "interactive",
        "logon_id": "0x3e7a1f",
        "linked_logon_id": "0x3e7a5c",
        "elevated_token": False,
        "logon_process": "User32",
        "authentication_package": "Negotiate",
        "workstation_name": "WIN-LAB-01",
        "process_name": "C:\\Windows\\System32\\svchost.exe",
    }
    assert "source_port" not in metadata  # recorded as 0: no port


def test_network_logon_fields():
    payload = auth("security_4624_network_logon")

    assert payload["source_ip"] == "192.0.2.50"
    metadata = payload["metadata"]
    assert metadata["source_port"] == 51544
    assert metadata["logon_type_name"] == "network"
    assert metadata["workstation_name"] == "LAB-CLIENT-07"
    assert metadata["authentication_package"] == "NTLM"
    assert metadata["elevated_token"] is True
    assert "process_name" not in metadata  # recorded as "-"
    assert "linked_logon_id" not in metadata  # recorded as 0x0


@pytest.mark.parametrize("name", SUPPORTED)
def test_placeholders_are_never_sent_as_values(name):
    metadata = auth(name)["metadata"]

    assert not [key for key, value in metadata.items() if value in ("-", "", "0x0", "S-1-0-0")]


def test_failed_logon_with_wrong_password():
    payload = auth("security_4625_wrong_password")

    assert payload["username"] == "WIN-LAB-01\\lab.user01"
    metadata = payload["metadata"]
    assert metadata["auth_outcome"] == "failure"
    assert metadata["failure_reason"] == "wrong_password"
    assert metadata["failure_status"] == "0xc000006d"
    assert metadata["failure_sub_status"] == "0xc000006a"


def test_failed_logon_for_unknown_account_withholds_the_typed_name():
    payload = auth("security_4625_unknown_account")

    assert "FIXTURE-MISTYPED-PASSWORD" not in json.dumps(payload)
    assert "username" not in payload
    assert payload["source_ip"] == "198.51.100.23"
    metadata = payload["metadata"]
    assert metadata["failure_reason"] == "user_name_does_not_exist"
    assert "mistyped password" in metadata["account_name_withheld"]


def test_unknown_account_name_can_be_kept_when_configured():
    the_mapper = mapper(privacy=AuthPrivacyConfig(redact_unknown_account_names=False))

    assert auth("security_4625_unknown_account", the_mapper)["username"] == (
        "FIXTURE-MISTYPED-PASSWORD"
    )


def test_logoff_fields():
    payload = auth("security_4634_logoff")

    assert payload["username"] == "WIN-LAB-01\\lab.user01"
    assert payload["metadata"]["logon_id"] == "0x3e7a1f"
    assert payload["metadata"]["logon_type"] == 2
    assert "auth_outcome" not in payload["metadata"]
    assert "source_ip" not in payload


def test_explicit_credentials_record_the_attempt_without_inventing_an_outcome():
    payload = auth("security_4648_explicit_credentials")

    assert payload["username"] == "WIN-LAB-01\\lab.user01"
    assert payload["source_ip"] == "::1"
    metadata = payload["metadata"]
    assert metadata["target_account"] == "WIN-LAB-01\\labadmin"
    assert metadata["target_server"] == "localhost"
    assert metadata["logon_id"] == "0x3e7a1f"
    assert "auth_outcome" not in metadata


def test_account_lockout_fields():
    payload = auth("security_4740_account_locked_out")

    assert payload["username"] == "lab.user03"
    assert payload["metadata"]["caller_computer"] == "WIN-LAB-01"
    assert payload["metadata"]["subject_account"] == "WORKGROUP\\WIN-LAB-01$"
    assert "auth_outcome" not in payload["metadata"]
    assert "source_ip" not in payload


@pytest.mark.parametrize("name", SUPPORTED)
def test_sids_and_logon_guids_are_not_sent_by_default(name):
    text = json.dumps(payloads(name))

    assert "S-1-5-21" not in text
    assert "LogonGuid" not in text and "00000000-0000-0000-0000-000000000000" not in text


def test_sids_can_be_enabled():
    the_mapper = mapper(privacy=AuthPrivacyConfig(include_user_sid=True))

    metadata = auth("security_4624_interactive_logon", the_mapper)["metadata"]

    assert metadata["target_user_sid"] == "S-1-5-21-1111111111-2222222222-3333333333-1001"
    assert metadata["subject_user_sid"] == "S-1-5-18"


def test_process_name_can_be_disabled():
    the_mapper = mapper(privacy=AuthPrivacyConfig(include_process_name=False))

    assert "process_name" not in auth("security_4624_interactive_logon", the_mapper)["metadata"]


def test_message_text_is_never_sent():
    result = mapper().to_payloads(event("security_4624_interactive_logon"), "An account was...")

    assert all("message" not in payload["metadata"] for payload in result)


def test_event_uid_is_deterministic_and_separate_from_the_event_id():
    first = auth("security_4624_interactive_logon")
    again = auth("security_4624_interactive_logon")

    assert first["event_uid"] == again["event_uid"]
    assert UUID(first["event_uid"]).version == 5
    assert first["metadata"]["windows_event_id"] == 4624


# --- selection -------------------------------------------------------------------------


def test_server_side_event_id_filter():
    assert mapper().event_ids("Security") == [4624, 4625, 4634, 4648, 4740]


@pytest.mark.parametrize(
    ("name", "selected"),
    [
        ("security_4624_interactive_logon", True),
        ("security_4624_window_manager_logon", True),
        ("security_4624_service_logon", False),  # logon type 5 is excluded by default
        ("security_4672_special_privileges", False),  # not an authentication event we map
        ("security_4647_user_logoff", False),  # supported, but not in the default list
    ],
)
def test_default_selection(name, selected):
    assert mapper().select("Security", event(name)) is selected


def test_4647_can_be_enabled():
    filters = AuthFilterConfig(event_ids=[4624, 4634, 4647])

    assert mapper(filters=filters).select("Security", event("security_4647_user_logoff"))


def test_accounts_can_be_excluded_with_wildcards():
    the_mapper = mapper(filters=AuthFilterConfig(exclude_accounts=["DWM-*"]))

    assert not the_mapper.select("Security", event("security_4624_window_manager_logon"))


def test_other_providers_are_ignored():
    xml = fixture_xml("security_4624_interactive_logon").replace(
        "Microsoft-Windows-Security-Auditing", "Lab-Fake-Provider"
    )

    assert not mapper().select("Security", event("", xml))


def test_events_from_another_computer_are_skipped(caplog):
    xml = fixture_xml("security_4624_interactive_logon").replace(
        "<Computer>WIN-LAB-01</Computer>", "<Computer>OTHER-PC</Computer>"
    )
    the_mapper = mapper()

    with caplog.at_level(logging.WARNING):
        assert not the_mapper.select("Security", event("", xml))
        assert not the_mapper.select("Security", event("", xml))

    assert caplog.text.count("another computer (OTHER-PC)") == 1


def test_fully_qualified_computer_name_counts_as_this_computer():
    xml = fixture_xml("security_4624_interactive_logon").replace(
        "<Computer>WIN-LAB-01</Computer>", "<Computer>WIN-LAB-01.lab.local</Computer>"
    )

    assert mapper().select("Security", event("", xml))


# --- activity metadata -------------------------------------------------------------------


def test_interactive_logon_also_produces_a_session_start_activity_record():
    auth_payload, activity = payloads("security_4624_interactive_logon")

    SecurityEvent.model_validate(activity)
    assert activity["category"] == "user_behavior"
    assert activity["event_type"] == "user_session_started"
    assert activity["username"] == "WIN-LAB-01\\lab.user01"
    assert activity["timestamp"] == auth_payload["timestamp"]
    assert activity["event_uid"] != auth_payload["event_uid"]
    metadata = activity["metadata"]
    assert metadata["record_kind"] == "activity_metadata"
    assert metadata["description"] == ACTIVITY_DESCRIPTION
    assert "not a threat assessment" in metadata["description"]
    assert metadata["derived_from_event_uid"] == auth_payload["event_uid"]
    assert metadata["derived_from_windows_event_id"] == 4624
    assert metadata["derived_from_windows_record_id"] == 120001
    assert metadata["logon_type_name"] == "interactive"
    assert metadata["logon_id"] == "0x3e7a1f"
    assert metadata["elevated_token"] is False
    assert "windows_event_id" not in metadata  # it is not itself a Windows event


def test_logoff_after_a_collected_logon_reports_the_session_duration():
    the_mapper = mapper()
    the_mapper.to_payloads(event("security_4624_interactive_logon"), None)

    _, ended = the_mapper.to_payloads(event("security_4634_logoff"), None)

    assert ended["event_type"] == "user_session_ended"
    assert ended["metadata"]["session_started_at"] == "2026-10-09T08:01:12.345678Z"
    assert ended["metadata"]["session_duration_seconds"] == 5400.0


def test_logoff_without_a_collected_logon_has_no_duration():
    _, ended = payloads("security_4634_logoff")

    assert "session_duration_seconds" not in ended["metadata"]
    assert "session_started_at" not in ended["metadata"]


@pytest.mark.parametrize(
    "name",
    [
        "security_4624_network_logon",  # logon type 3 is not in activity.logon_types
        "security_4624_window_manager_logon",  # DWM-* is a system account, not a person
        "security_4625_wrong_password",
        "security_4648_explicit_credentials",
        "security_4740_account_locked_out",
    ],
)
def test_no_activity_record_for_other_events(name):
    assert len(payloads(name)) == 1


def test_activity_records_can_be_disabled():
    the_mapper = mapper(activity=ActivityConfig(enabled=False))

    assert len(payloads("security_4624_interactive_logon", the_mapper)) == 1


def test_activity_logon_types_are_configurable():
    the_mapper = mapper(activity=ActivityConfig(logon_types=[3]))

    assert len(payloads("security_4624_network_logon", the_mapper)) == 2


def test_session_tracker_forgets_the_oldest_sessions_beyond_its_limit():
    tracker = SessionTracker(max_open=2)
    at = datetime(2026, 10, 9, tzinfo=UTC)
    for logon_id in ("0x1", "0x2", "0x3"):
        tracker.started((logon_id, "lab.user01"), at)

    assert tracker.ended(("0x1", "lab.user01")) is None
    assert tracker.ended(("0x3", "lab.user01")) == at


# --- helpers -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "patterns", "expected"),
    [
        ("WORKGROUP\\WIN-LAB-01$", ["*$"], True),
        ("Window Manager\\DWM-1", ["DWM-*"], True),
        ("NT AUTHORITY\\SYSTEM", ["system"], True),
        ("WIN-LAB-01\\lab.user01", ["DWM-*", "*$"], False),
        (None, ["*"], False),
    ],
)
def test_account_matches(name, patterns, expected):
    assert account_matches(name, patterns) is expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [("-", None), ("", None), ("0x0", None), ("S-1-0-0", None), (" User32 ", "User32")],
)
def test_recorded(value, expected):
    assert recorded(value) == expected
