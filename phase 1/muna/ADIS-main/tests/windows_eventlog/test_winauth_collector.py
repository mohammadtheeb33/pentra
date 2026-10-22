"""Authentication collector behaviour on Security fixtures (in-memory log, no real events)."""

import json
import logging

from adis.collectors.gateway_client import Delivery, DeliveryResult
from adis.collectors.windows_eventlog.reader import ChannelUnavailable
from adis.common.schema import EventCategory
from adis.kafka.topics import topic_for

from .conftest import fixture_xml

RETRY = DeliveryResult(Delivery.RETRY, "HTTP 503 kafka_unavailable", 503)
OK = DeliveryResult(Delivery.DELIVERED, "published to Kafka")

# In EventRecordID order, as they would appear in the Security log.
FIXTURES_IN_LOG_ORDER = [
    "security_4624_service_logon",  # 119990: logon type 5, filtered out
    "security_4624_window_manager_logon",  # 119995
    "security_4625_wrong_password",  # 119999
    "security_4624_interactive_logon",  # 120001
    "security_4672_special_privileges",  # 120002: not requested from the log at all
    "security_4624_network_logon",  # 120010
    "security_4625_unknown_account",  # 120011
    "security_4648_explicit_credentials",  # 120012
    "security_4740_account_locked_out",  # 120013
    "security_4647_user_logoff",  # 120019: not in the default event_ids
    "security_4634_logoff",  # 120020
]
EXPECTED_EVENT_TYPES = [
    "logon_success",
    "logon_failure",
    "logon_success",
    "user_session_started",
    "logon_success",
    "logon_failure",
    "explicit_credential_logon",
    "account_locked_out",
    "logoff",
    "user_session_ended",
]


def add_fixtures(event_log, names=FIXTURES_IN_LOG_ORDER) -> None:
    for name in names:
        event_log.add_raw("Security", fixture_xml(name))


def test_first_run_does_not_collect_history(make_auth_collector, event_log, gateway, tmp_path):
    add_fixtures(event_log)

    make_auth_collector().poll_once()

    assert gateway.payloads == []
    state = json.loads((tmp_path / "auth_state.json").read_text(encoding="utf-8"))
    assert state["channels"]["Security"]["record_id"] == 120020


def test_new_security_events_flow_to_auth_events(make_auth_collector, event_log, gateway):
    collector = make_auth_collector()
    collector.poll_once()
    add_fixtures(event_log)

    stats = collector.poll_once()

    assert [p["event_type"] for p in gateway.payloads] == EXPECTED_EVENT_TYPES
    assert {topic_for(EventCategory(p["category"])) for p in gateway.payloads} == {"auth_events"}
    assert [p["category"] for p in gateway.payloads].count("user_behavior") == 2
    assert (stats.read, stats.filtered, stats.delivered) == (9, 1, 10)
    assert collector.checkpoints["Security"] == 120020


def test_only_requested_event_ids_are_read(make_auth_collector, event_log):
    collector = make_auth_collector()
    collector.poll_once()

    assert event_log.event_id_filters[-1] == [4624, 4625, 4634, 4648, 4740]


def test_nothing_is_sent_twice(make_auth_collector, event_log, gateway):
    collector = make_auth_collector()
    collector.poll_once()
    add_fixtures(event_log)
    collector.poll_once()
    sent = len(gateway.payloads)

    collector.poll_once()
    make_auth_collector().poll_once()  # restart with the same state file

    assert len(gateway.payloads) == sent


def test_interrupted_event_resends_only_what_was_not_delivered(
    make_auth_collector, event_log, gateway, clock
):
    collector = make_auth_collector()
    collector.poll_once()
    add_fixtures(event_log, ["security_4624_interactive_logon"])
    gateway.outcomes = [OK, RETRY]  # the logon goes through, its activity record does not

    collector.poll_once()
    assert collector.checkpoints["Security"] == 0
    clock.now += 10
    collector.poll_once()

    assert [p["event_type"] for p in gateway.attempts] == [
        "logon_success",
        "user_session_started",
        "user_session_started",
    ]
    assert [p["event_type"] for p in gateway.payloads] == ["logon_success", "user_session_started"]
    assert collector.checkpoints["Security"] == 120001


def test_session_durations_need_the_logon_in_the_same_run(make_auth_collector, event_log, gateway):
    first_run = make_auth_collector()
    first_run.poll_once()
    add_fixtures(event_log, ["security_4624_interactive_logon"])
    first_run.poll_once()
    add_fixtures(event_log, ["security_4634_logoff"])

    make_auth_collector().poll_once()  # restarted: the logon happened before this process

    ended = gateway.payloads[-1]
    assert ended["event_type"] == "user_session_ended"
    assert "session_duration_seconds" not in ended["metadata"]


def test_missing_permission_is_reported_and_nothing_breaks(
    make_auth_collector, event_log, gateway, caplog
):
    event_log.unavailable["Security"] = ChannelUnavailable(
        "Security",
        "Access denied reading the 'Security' log. Run the collector as a member of the "
        "'Event Log Readers' group or as administrator.",
        access_denied=True,
    )

    with caplog.at_level(logging.WARNING):
        stats = make_auth_collector().poll_once()

    assert gateway.payloads == []
    assert stats.read == 0
    assert "Event Log Readers" in caplog.text


def test_exported_file_is_read_from_its_start(make_auth_collector, event_log, gateway):
    add_fixtures(event_log)  # already in the "file" before the collector starts

    make_auth_collector(start_from_oldest=True).poll_once()

    assert [p["event_type"] for p in gateway.payloads] == EXPECTED_EVENT_TYPES


def test_events_of_another_computer_are_not_collected(make_auth_collector, event_log, gateway):
    collector = make_auth_collector()
    collector.poll_once()
    other = fixture_xml("security_4624_interactive_logon").replace(
        "<Computer>WIN-LAB-01</Computer>", "<Computer>OTHER-PC</Computer>"
    )
    event_log.add_raw("Security", other)

    stats = collector.poll_once()

    assert gateway.payloads == []
    assert stats.filtered == 1
