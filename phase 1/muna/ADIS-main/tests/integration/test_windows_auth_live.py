"""LIVE tests against this computer's real event logs (read-only; nothing is sent anywhere).

Opt in with:  $env:ADIS_WINEVT_LIVE = "1"
Some tests depend on the permissions of the PowerShell window running them:
* not elevated: the Security log must be refused with guidance (no crash);
* elevated or member of "Event Log Readers": real logon events must convert cleanly.
"""

import ctypes
import os
import subprocess
import sys
from pathlib import Path

import pytest

from adis.collectors.windows_auth.config import AuthCollectorConfig
from adis.collectors.windows_auth.mapping import AuthEventMapper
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

REPO_CONFIG = Path(__file__).resolve().parents[2] / "config" / "windows_auth.toml"


def elevated() -> bool:
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


@pytest.fixture
def reader():
    from adis.collectors.windows_eventlog.reader import WindowsEventLogReader

    return WindowsEventLogReader()


def security_log_readable(reader) -> bool:
    from adis.collectors.windows_eventlog.reader import ChannelUnavailable

    try:
        reader.newest_record_id("Security")
    except ChannelUnavailable:
        return False
    return True


def test_security_log_access_is_refused_with_guidance_when_not_permitted(reader):
    from adis.collectors.windows_eventlog.reader import ChannelUnavailable

    if security_log_readable(reader):
        pytest.skip("this window may read the Security log (elevated or Event Log Readers)")

    with pytest.raises(ChannelUnavailable) as refused:
        reader.newest_record_id("Security")

    assert refused.value.access_denied
    assert "Event Log Readers" in refused.value.reason


def test_collector_exits_with_guidance_when_not_permitted(reader, caplog):
    from adis.collectors.windows_auth.__main__ import EXIT_NO_ACCESS, main

    if security_log_readable(reader):
        pytest.skip("this window may read the Security log (elevated or Event Log Readers)")

    assert main(["--dry-run", "--once", "--config", str(REPO_CONFIG)]) == EXIT_NO_ACCESS
    assert "Run as administrator" in caplog.text
    assert "never changes these settings" in caplog.text


def test_real_logon_events_convert_to_valid_payloads(reader):
    if not security_log_readable(reader):
        pytest.skip("the Security log is not readable from this window (not elevated)")
    mapper = AuthEventMapper(AuthCollectorConfig())
    newest = reader.newest_record_id("Security") or 0

    raw_events = reader.read_after(
        "Security", max(newest - 50_000, 0), limit=100, event_ids=mapper.event_ids("Security")
    )

    if not raw_events:
        pytest.skip("no logon/logoff events in the recent Security log; check the audit policy")
    converted = 0
    for raw in raw_events:
        event = parse_event_xml(raw.xml)
        if mapper.select("Security", event):
            for payload in mapper.to_payloads(event, None):
                SecurityEvent.model_validate(payload)
                converted += 1
    assert converted > 0


def test_exported_evtx_file_is_read_like_a_log(tmp_path):
    """The --evtx path, checked with a System log export (no administrator rights needed)."""
    from adis.collectors.windows_eventlog.reader import WindowsEventLogReader

    target = tmp_path / "system-last-day.evtx"
    query = "/q:*[System[TimeCreated[timediff(@SystemTime) <= 86400000]]]"
    result = subprocess.run(
        ["wevtutil", "epl", "System", str(target), query],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        pytest.skip(f"wevtutil could not export the System log: {result.stderr.strip()}")

    file_reader = WindowsEventLogReader(from_files=True)
    oldest = file_reader.oldest_record_id(str(target))
    newest = file_reader.newest_record_id(str(target))
    events = file_reader.read_after(str(target), 0, limit=20)

    assert oldest is not None and newest is not None and oldest <= newest
    assert events
    assert {parse_event_xml(raw.xml).channel for raw in events} == {"System"}


def test_missing_evtx_file_is_reported():
    from adis.collectors.windows_eventlog.reader import ChannelUnavailable, WindowsEventLogReader

    with pytest.raises(ChannelUnavailable, match="does not exist"):
        WindowsEventLogReader(from_files=True).newest_record_id(r"C:\adis-no-such-file.evtx")
