"""Parsing of rendered Windows event XML (fixture files, not the live event log)."""

from datetime import UTC, datetime

import pytest

from adis.collectors.windows_eventlog.parser import (
    EventParseError,
    parse_event_xml,
    parse_system_time,
    record_id_hint,
)

from .conftest import fixture_xml


def test_system_fields_are_extracted():
    event = parse_event_xml(fixture_xml("system_7045_service_installed"))

    assert event.channel == "System"
    assert event.provider == "Service Control Manager"
    assert event.event_id == 7045
    assert event.qualifiers == 16384
    assert event.record_id == 5120
    assert event.level == 4
    assert event.version == 0
    assert event.task == 0
    assert event.keywords == "0x8080000000000000"
    assert event.computer == "WIN-LAB-01"
    assert event.process_id == 812
    assert event.thread_id == 9140
    assert event.user_sid == "S-1-5-21-1111111111-2222222222-3333333333-1001"
    assert event.time_created == datetime(2026, 10, 9, 21, 20, 11, 483671, tzinfo=UTC)


def test_named_event_data_keeps_order():
    event = parse_event_xml(fixture_xml("system_7045_service_installed"))

    assert [name for name, _ in event.data] == [
        "ServiceName",
        "ImagePath",
        "ServiceType",
        "StartType",
        "AccountName",
    ]
    assert dict(event.data)["ImagePath"] == r"C:\Program Files\AdisLab\lab-service.exe"


def test_unnamed_data_and_binary_are_handled():
    event = parse_event_xml(fixture_xml("application_11707_software_installed"))

    assert event.data[0] == (
        None,
        "Product: ADIS Lab Tool -- Installation operation completed successfully.",
    )
    assert len(event.data) == 4  # the <Binary> element is ignored


def test_user_data_leaf_fields_are_flattened():
    event = parse_event_xml(fixture_xml("system_104_log_cleared"))

    assert event.provider == "Microsoft-Windows-Eventlog"
    assert dict(event.data) == {
        "SubjectUserName": "lab.user01",
        "SubjectDomainName": "WIN-LAB-01",
        "Channel": "Application",
        "BackupPath": "",
    }


def test_empty_security_element_means_no_sid():
    assert parse_event_xml(fixture_xml("system_7036_service_state_changed")).user_sid is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-10-09T21:20:11.4836719Z", datetime(2026, 10, 9, 21, 20, 11, 483671, tzinfo=UTC)),
        ("2026-10-09T06:02:45.123456789Z", datetime(2026, 10, 9, 6, 2, 45, 123456, tzinfo=UTC)),
        ("2026-10-09T06:02:45.5Z", datetime(2026, 10, 9, 6, 2, 45, 500000, tzinfo=UTC)),
        ("2026-10-09T06:02:45Z", datetime(2026, 10, 9, 6, 2, 45, tzinfo=UTC)),
    ],
)
def test_system_time_with_up_to_nine_fraction_digits(value, expected):
    assert parse_system_time(value) == expected


@pytest.mark.parametrize("value", [None, "", "2026-10-09 06:02:45", "yesterday"])
def test_bad_system_time_is_rejected(value):
    with pytest.raises(EventParseError):
        parse_system_time(value)


@pytest.mark.parametrize(
    "xml",
    [
        "<Event><System>",
        "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'/>",
        fixture_xml("system_7036_service_state_changed").replace(
            "<EventRecordID>5121</EventRecordID>", ""
        ),
        '<!DOCTYPE x [<!ENTITY a "aaaa">]>' + fixture_xml("system_7036_service_state_changed"),
    ],
    ids=["malformed", "no-system", "no-record-id", "dtd"],
)
def test_invalid_event_xml_raises(xml):
    with pytest.raises(EventParseError):
        parse_event_xml(xml)


def test_record_id_can_be_found_in_unparseable_xml():
    assert record_id_hint("<Event><EventRecordID>42</EventRecordID><broken") == 42
    assert record_id_hint("<Event/>") is None
