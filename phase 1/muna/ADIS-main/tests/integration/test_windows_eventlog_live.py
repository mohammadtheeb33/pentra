"""LIVE tests: read this computer's real System and Application logs (read-only).

Nothing is sent anywhere. Opt in with:  $env:ADIS_WINEVT_LIVE = "1"
"""

import os
import sys

import pytest

from adis.collectors.windows_eventlog.config import PrivacyConfig
from adis.collectors.windows_eventlog.mapping import to_security_event
from adis.collectors.windows_eventlog.parser import parse_event_xml
from adis.common.schema import SecurityEvent

pytestmark = [
    pytest.mark.windows_eventlog,
    pytest.mark.skipif(sys.platform != "win32", reason="Windows only"),
    pytest.mark.skipif(
        os.environ.get("ADIS_WINEVT_LIVE") != "1",
        reason="reads the real event log; set ADIS_WINEVT_LIVE=1 to run",
    ),
]


@pytest.fixture
def reader():
    from adis.collectors.windows_eventlog.reader import WindowsEventLogReader

    return WindowsEventLogReader(include_message=True)


@pytest.mark.parametrize("channel", ["System", "Application"])
def test_latest_real_events_parse_and_validate(reader, channel):
    newest = reader.newest_record_id(channel)
    assert newest is not None, f"the {channel} log is empty"

    raw_events = reader.read_after(channel, max(newest - 10, 0), limit=10)

    assert raw_events
    for raw in raw_events:
        event = parse_event_xml(raw.xml)
        assert event.channel == channel
        payload = to_security_event(event, PrivacyConfig(), raw.message)
        SecurityEvent.model_validate(payload)


def test_reading_without_administrator_rights(reader):
    from adis.collectors.windows_eventlog.reader import ChannelUnavailable

    oldest = reader.oldest_record_id("System")
    newest = reader.newest_record_id("System")
    assert oldest is not None and newest is not None and oldest <= newest
    with pytest.raises(ChannelUnavailable, match="does not exist"):
        reader.newest_record_id("ADIS-No-Such-Channel/Operational")
