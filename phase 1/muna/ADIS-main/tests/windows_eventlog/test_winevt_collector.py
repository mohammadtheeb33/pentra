"""Collector behaviour with an in-memory event log and gateway (no real event log is read)."""

import json
import logging

from adis.collectors.gateway_client import Delivery, DeliveryResult
from adis.collectors.windows_eventlog.reader import ChannelUnavailable

from .conftest import fixture_xml

RETRY = DeliveryResult(Delivery.RETRY, "HTTP 503 kafka_unavailable", 503)
REJECTED = DeliveryResult(Delivery.REJECTED, "HTTP 422 validation_error", 422)


def saved_checkpoints(state_file) -> dict[str, int]:
    channels = json.loads(state_file.read_text(encoding="utf-8"))["channels"]
    return {name: entry["record_id"] for name, entry in channels.items()}


def test_first_run_does_not_collect_history(make_collector, event_log, gateway, state_file):
    for _ in range(3):
        event_log.add("System", level=2)
    event_log.add("Application", level=2)

    make_collector().poll_once()

    assert gateway.payloads == []
    assert saved_checkpoints(state_file) == {"System": 3, "Application": 1}


def test_new_events_are_sent_exactly_once(make_collector, event_log, gateway):
    collector = make_collector()
    collector.poll_once()
    first = event_log.add("System", level=2)
    second = event_log.add("Application", level=3, provider="LabApp", event_id=3001)

    stats = collector.poll_once()
    collector.poll_once()

    assert gateway.sent() == [first, second]
    assert stats.delivered == 2


def test_restart_resumes_from_the_checkpoint(make_collector, event_log, gateway):
    first_run = make_collector()
    first_run.poll_once()
    sent_before_restart = event_log.add("System", level=2)
    first_run.poll_once()
    sent_after_restart = event_log.add("System", level=2)

    make_collector().poll_once()  # a new process, same state file

    assert gateway.sent() == [sent_before_restart, sent_after_restart]


def test_backfill_collects_only_the_requested_window(make_collector, event_log, gateway):
    event_log.add("System", level=2, minutes_ago=120)
    recent = [event_log.add("System", level=2, minutes_ago=m) for m in (20, 5)]

    make_collector(initial_backfill_minutes=30).poll_once()

    assert gateway.sent("System") == recent


def test_filtering_follows_the_channel_configuration(
    make_collector, event_log, gateway, state_file
):
    collector = make_collector()
    collector.poll_once()
    event_log.add("System", event_id=7036, level=4)  # information, not listed: skipped
    event_log.add("System", event_id=10016, level=3, provider="Microsoft-Windows-DistributedCOM")
    installed = event_log.add("System", event_id=7045, level=4)  # listed in extra_event_ids
    error = event_log.add("System", event_id=7000, level=2)

    stats = collector.poll_once()

    assert gateway.sent() == [installed, error]
    assert stats.filtered == 2
    assert saved_checkpoints(state_file)["System"] == error


def test_excluded_providers_are_skipped(make_collector, event_log, gateway):
    from adis.collectors.windows_eventlog.config import ChannelConfig

    channel = ChannelConfig(name="Application", exclude_providers=["noisyapp"])
    collector = make_collector(channels=[channel])
    collector.poll_once()
    event_log.add("Application", level=2, provider="NoisyApp", event_id=1)
    kept = event_log.add("Application", level=2, provider="LabApp", event_id=2)

    collector.poll_once()

    assert gateway.sent() == [kept]


def test_unavailable_gateway_pauses_and_resends_the_same_event(
    make_collector, event_log, gateway, clock, state_file
):
    collector = make_collector()
    collector.poll_once()
    first = event_log.add("System", level=2)
    second = event_log.add("System", level=2)
    gateway.outcomes = [RETRY]

    stats = collector.poll_once()

    assert stats.waiting_for_gateway
    assert gateway.sent() == []
    assert saved_checkpoints(state_file)["System"] == first - 1

    clock.now += 1  # still inside the 5 s pause: nothing is read or sent
    assert collector.poll_once().waiting_for_gateway
    assert event_log.reads.count("System") == 2

    clock.now += 5
    collector.poll_once()
    assert gateway.sent() == [first, second]


def test_retry_pause_doubles_up_to_the_maximum(make_collector, event_log, gateway, clock):
    collector = make_collector(retry_initial_seconds=5, retry_max_seconds=12)
    collector.poll_once()
    event_log.add("System", level=2)
    gateway.outcomes = [RETRY] * 5
    attempt_times = []

    for _ in range(45):  # poll once per simulated second
        before = len(gateway.attempts)
        collector.poll_once()
        if len(gateway.attempts) > before:
            attempt_times.append(clock.now)
        clock.now += 1

    gaps = [b - a for a, b in zip(attempt_times, attempt_times[1:], strict=False)]
    assert gaps[:4] == [5, 10, 12, 12]


def test_resent_event_keeps_its_event_uid(make_collector, event_log, gateway, clock):
    collector = make_collector()
    collector.poll_once()
    event_log.add("System", level=2)
    gateway.outcomes = [RETRY]

    collector.poll_once()
    clock.now += 10
    collector.poll_once()

    first_try, second_try = gateway.attempts
    assert first_try["event_uid"] == second_try["event_uid"]
    assert gateway.payloads == [second_try]


def test_rejected_event_is_logged_and_skipped(make_collector, event_log, gateway, caplog):
    collector = make_collector()
    collector.poll_once()
    rejected = event_log.add("System", level=2)
    accepted = event_log.add("System", level=2)
    gateway.outcomes = [REJECTED]

    with caplog.at_level(logging.WARNING):
        stats = collector.poll_once()

    assert stats.rejected == 1
    assert gateway.sent() == [accepted]
    assert f"gateway rejected record {rejected}" in caplog.text


def test_event_that_does_not_fit_the_schema_is_not_sent(make_collector, event_log, gateway, caplog):
    collector = make_collector()
    collector.poll_once()
    event_log.add("System", level=2, computer="bad host name!")

    with caplog.at_level(logging.WARNING):
        stats = collector.poll_once()

    assert gateway.payloads == []
    assert stats.rejected == 1
    assert "hostname_format" in caplog.text


def test_unreadable_channel_does_not_stop_the_other(
    make_collector, event_log, gateway, clock, caplog
):
    collector = make_collector(channel_retry_seconds=60)
    collector.poll_once()
    event_log.unavailable["System"] = ChannelUnavailable(
        "System", "Access denied reading the 'System' log.", access_denied=True
    )
    application = event_log.add("Application", level=2)

    with caplog.at_level(logging.WARNING):
        collector.poll_once()

    assert gateway.sent() == [application]
    assert "Access denied" in caplog.text

    del event_log.unavailable["System"]
    system = event_log.add("System", level=2)
    collector.poll_once()
    assert gateway.sent("System") == []  # not retried within channel_retry_seconds
    clock.now += 61
    collector.poll_once()
    assert gateway.sent("System") == [system]


def test_missing_channel_is_reported(make_collector, gateway, caplog):
    from adis.collectors.windows_eventlog.config import ChannelConfig

    collector = make_collector(channels=[ChannelConfig(name="Lab-Missing/Operational")])

    with caplog.at_level(logging.WARNING):
        collector.poll_once()

    assert "does not exist on this computer" in caplog.text


def test_cleared_log_is_collected_from_its_start(make_collector, event_log, gateway, caplog):
    for _ in range(50):
        event_log.add("System", level=4, event_id=7036)
    collector = make_collector()
    collector.poll_once()
    event_log.clear("System")
    cleared = event_log.add("System", level=4, event_id=104, provider="Microsoft-Windows-Eventlog")
    after = event_log.add("System", level=2)

    with caplog.at_level(logging.WARNING):
        collector.poll_once()

    assert gateway.sent() == [cleared, after]
    assert "log was cleared" in caplog.text


def test_overwritten_records_are_reported(make_collector, event_log, gateway, caplog):
    for _ in range(3):
        event_log.add("System", level=2)
    collector = make_collector()
    collector.poll_once()
    for _ in range(4):
        event_log.add("System", level=2)
    event_log.drop_oldest("System", 6)  # records 4-6 were overwritten before collection

    with caplog.at_level(logging.WARNING):
        collector.poll_once()

    assert gateway.sent() == [7]
    assert "records 4 to 6 were overwritten" in caplog.text


def test_unparseable_event_is_skipped_with_its_record_id(
    make_collector, event_log, gateway, state_file
):
    collector = make_collector()
    collector.poll_once()
    event_log.add_raw("System", "<Event><EventRecordID>1</EventRecordID><broken")
    valid = event_log.add("System", level=2)

    stats = collector.poll_once()

    assert stats.unparsed == 1
    assert gateway.sent() == [valid]
    assert saved_checkpoints(state_file)["System"] == valid


def test_fixture_events_flow_through_the_collector(make_collector, event_log, gateway):
    collector = make_collector()
    collector.poll_once()
    for name in (
        "system_41_kernel_power",  # critical: sent
        "system_7045_service_installed",  # information, but listed in extra_event_ids: sent
        "system_7036_service_state_changed",  # information: filtered out
        "system_10016_dcom",  # warning, but in exclude_event_ids: filtered out
    ):
        event_log.add_raw("System", fixture_xml(name))

    collector.poll_once()

    assert [p["event_type"] for p in gateway.payloads] == ["unexpected_reboot", "service_installed"]


def test_max_events_per_poll_limits_each_poll(make_collector, event_log, gateway):
    collector = make_collector(max_events_per_poll=2)
    collector.poll_once()
    for _ in range(5):
        event_log.add("System", level=2)

    collector.poll_once()
    assert gateway.sent() == [1, 2]
    collector.poll_once()
    collector.poll_once()
    assert gateway.sent() == [1, 2, 3, 4, 5]


def test_checkpoint_is_saved_when_interrupted(make_collector, event_log, gateway, state_file):
    collector = make_collector()
    collector.poll_once()
    delivered = event_log.add("System", level=2)
    event_log.add("System", level=2)
    gateway.outcomes = [DeliveryResult(Delivery.DELIVERED, "ok"), KeyboardInterrupt()]

    try:
        collector.poll_once()
    except KeyboardInterrupt:
        pass

    assert saved_checkpoints(state_file)["System"] == delivered


def test_disabled_channel_is_not_read(make_collector, event_log):
    from adis.collectors.windows_eventlog.config import ChannelConfig

    channels = [ChannelConfig(name="System", enabled=False), ChannelConfig(name="Application")]
    make_collector(channels=channels).poll_once()

    assert "System" not in event_log.reads
