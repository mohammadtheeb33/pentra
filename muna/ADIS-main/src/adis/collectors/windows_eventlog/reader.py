"""Read events from local Windows Event Log channels through the native Evt* API (pywin32).

Only the local computer is queried; no remote session is ever opened. Reading the System
and Application logs needs no administrator rights; the Security log does (or membership of
the "Event Log Readers" group). Exported ``.evtx`` files can be read instead of live channels.
"""

import logging
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Protocol

from adis.collectors.windows_eventlog.parser import record_id_hint

logger = logging.getLogger(__name__)

ERROR_FILE_NOT_FOUND = 2
ERROR_PATH_NOT_FOUND = 3
ERROR_ACCESS_DENIED = 5
ERROR_EVT_CHANNEL_NOT_FOUND = 15007
_BATCH_SIZE = 50
_PROVIDER_NAME = re.compile(r"<Provider\s+Name=['\"]([^'\"]+)['\"]")


class ChannelUnavailable(Exception):
    """A channel cannot be read right now: missing, access denied, or service error."""

    def __init__(self, channel: str, reason: str, *, access_denied: bool = False) -> None:
        super().__init__(reason)
        self.channel = channel
        self.reason = reason
        self.access_denied = access_denied


@dataclass(frozen=True)
class RawEvent:
    xml: str
    message: str | None = None


class EventSource(Protocol):
    """What the collector needs from an event log. Tests provide an in-memory version."""

    def newest_record_id(self, channel: str) -> int | None: ...

    def oldest_record_id(self, channel: str) -> int | None: ...

    def first_record_id_since(self, channel: str, minutes: int) -> int | None: ...

    def read_after(
        self,
        channel: str,
        record_id: int,
        limit: int,
        event_ids: Sequence[int] | None = None,
    ) -> list[RawEvent]: ...


class WindowsEventLogReader:
    """``EventSource`` backed by EvtQuery/EvtNext/EvtRender on the local computer.

    With ``from_files=True`` the "channel" names are paths of exported ``.evtx`` files.
    """

    def __init__(self, *, include_message: bool = False, from_files: bool = False) -> None:
        try:
            import pywintypes
            import win32evtlog
        except ImportError as exc:  # pragma: no cover - only on a broken install
            raise RuntimeError(
                "pywin32 is required to read the Windows Event Log: pip install pywin32"
            ) from exc
        self._evt: Any = win32evtlog
        self._error: Any = pywintypes.error
        self._include_message = include_message
        self._from_files = from_files
        self._publishers: dict[str, Any] = {}

    def newest_record_id(self, channel: str) -> int | None:
        return self._first_record_id(channel, "*", reverse=True)

    def oldest_record_id(self, channel: str) -> int | None:
        return self._first_record_id(channel, "*", reverse=False)

    def first_record_id_since(self, channel: str, minutes: int) -> int | None:
        window_ms = int(minutes) * 60_000
        xpath = f"*[System[TimeCreated[timediff(@SystemTime) <= {window_ms}]]]"
        return self._first_record_id(channel, xpath, reverse=False)

    def read_after(
        self,
        channel: str,
        record_id: int,
        limit: int,
        event_ids: Sequence[int] | None = None,
    ) -> list[RawEvent]:
        query = self._query(channel, after_record_xpath(record_id, event_ids))
        events: list[RawEvent] = []
        while len(events) < limit:
            batch = self._next(channel, query, min(_BATCH_SIZE, limit - len(events)))
            if not batch:
                break
            for handle in batch:
                xml = self._render(channel, handle)
                message = self._message(handle, xml) if self._include_message else None
                events.append(RawEvent(xml, message))
        return events

    def _first_record_id(self, channel: str, xpath: str, *, reverse: bool) -> int | None:
        batch = self._next(channel, self._query(channel, xpath, reverse=reverse), 1)
        return record_id_hint(self._render(channel, batch[0])) if batch else None

    def _query(self, channel: str, xpath: str, *, reverse: bool = False) -> Any:
        evt = self._evt
        direction = evt.EvtQueryReverseDirection if reverse else evt.EvtQueryForwardDirection
        source = evt.EvtQueryFilePath if self._from_files else evt.EvtQueryChannelPath
        try:
            return evt.EvtQuery(channel, source | direction, xpath)
        except self._error as exc:
            raise _unavailable(channel, exc, is_file=self._from_files) from exc

    def _next(self, channel: str, query: Any, count: int) -> tuple[Any, ...]:
        try:
            return self._evt.EvtNext(query, count)
        except self._error as exc:
            raise _unavailable(channel, exc) from exc

    def _render(self, channel: str, handle: Any) -> str:
        try:
            return self._evt.EvtRender(handle, self._evt.EvtRenderEventXml)
        except self._error as exc:
            raise _unavailable(channel, exc) from exc

    def _message(self, handle: Any, xml: str) -> str | None:
        match = _PROVIDER_NAME.search(xml)
        if match is None:
            return None
        provider = match.group(1)
        if provider not in self._publishers:
            try:
                self._publishers[provider] = self._evt.EvtOpenPublisherMetadata(provider)
            except self._error:
                self._publishers[provider] = None
        metadata = self._publishers[provider]
        if metadata is None:
            return None
        try:
            return self._evt.EvtFormatMessage(metadata, handle, self._evt.EvtFormatMessageEvent)
        except self._error:
            return None


def after_record_xpath(record_id: int, event_ids: Sequence[int] | None = None) -> str:
    """XPath selecting events newer than ``record_id``, optionally only the given Event IDs.

    Filtering by Event ID inside the query means the Event Log service skips other events
    itself, which matters for the busy Security log.
    """
    condition = f"EventRecordID > {int(record_id)}"
    if event_ids:
        ids = " or ".join(f"EventID={int(event_id)}" for event_id in sorted(set(event_ids)))
        condition = f"({ids}) and {condition}"
    return f"*[System[{condition}]]"


def _unavailable(channel: str, exc: Any, *, is_file: bool = False) -> ChannelUnavailable:
    code = getattr(exc, "winerror", None)
    if is_file and code in (ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND):
        return ChannelUnavailable(channel, f"The event log file '{channel}' does not exist.")
    if code == ERROR_ACCESS_DENIED:
        return ChannelUnavailable(
            channel,
            f"Access denied reading the '{channel}' log. Run the collector as a member of the "
            "'Event Log Readers' group or as administrator. (Audit policies are not changed.)",
            access_denied=True,
        )
    if code == ERROR_EVT_CHANNEL_NOT_FOUND:
        return ChannelUnavailable(channel, f"The '{channel}' log does not exist on this computer.")
    detail = getattr(exc, "strerror", None) or str(exc)
    return ChannelUnavailable(
        channel, f"Cannot read the '{channel}' log (Windows error {code}: {detail})."
    )
