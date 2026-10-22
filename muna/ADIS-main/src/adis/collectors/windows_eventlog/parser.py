"""Parse the XML that the Windows Event Log API renders for one event."""

import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
_SYSTEM_TIME = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z")
_RECORD_ID = re.compile(r"<EventRecordID>\s*(\d+)\s*</EventRecordID>")


class EventParseError(ValueError):
    """The event XML is malformed or lacks a required field."""


@dataclass(frozen=True)
class WindowsEvent:
    channel: str
    provider: str
    event_id: int
    record_id: int
    time_created: datetime
    computer: str
    level: int
    qualifiers: int | None = None
    version: int | None = None
    task: int | None = None
    opcode: int | None = None
    keywords: str | None = None
    process_id: int | None = None
    thread_id: int | None = None
    user_sid: str | None = None
    # EventData / UserData fields in document order; the name is None for unnamed <Data>.
    data: tuple[tuple[str | None, str], ...] = ()


def record_id_hint(xml: str) -> int | None:
    """EventRecordID found by a plain text search, for events that cannot be parsed."""
    match = _RECORD_ID.search(xml)
    return int(match.group(1)) if match else None


def parse_system_time(value: str | None) -> datetime:
    """Parse ``TimeCreated/@SystemTime`` (UTC, up to 9 fractional digits) to a datetime."""
    if not value:
        raise EventParseError("event has no TimeCreated/@SystemTime")
    match = _SYSTEM_TIME.fullmatch(value.strip())
    if match is None:
        raise EventParseError(f"unrecognised SystemTime {value!r}")
    base = datetime.strptime(match.group(1), "%Y-%m-%dT%H:%M:%S")
    microseconds = int((match.group(2) or "0")[:6].ljust(6, "0"))
    return base.replace(microsecond=microseconds, tzinfo=UTC)


def parse_event_xml(xml: str) -> WindowsEvent:
    # Event XML from the Windows API never declares a DTD; refuse one rather than expand it.
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise EventParseError("event XML must not contain a DTD")
    try:
        root = ET.fromstring(xml)
    except ET.ParseError as exc:
        raise EventParseError(f"malformed event XML ({exc})") from None

    system = root.find(f"{_NS}System")
    if system is None:
        raise EventParseError("event XML has no <System> element")
    provider = system.find(f"{_NS}Provider")
    event_id = system.find(f"{_NS}EventID")
    time_created = system.find(f"{_NS}TimeCreated")
    execution = system.find(f"{_NS}Execution")
    security = system.find(f"{_NS}Security")

    return WindowsEvent(
        channel=_required_text(system, "Channel"),
        provider=(provider.get("Name") if provider is not None else None) or "unknown",
        event_id=_required_int(system, "EventID"),
        record_id=_required_int(system, "EventRecordID"),
        time_created=parse_system_time(
            time_created.get("SystemTime") if time_created is not None else None
        ),
        computer=_required_text(system, "Computer"),
        level=_optional_int(system, "Level") or 0,
        qualifiers=_to_int(event_id.get("Qualifiers")) if event_id is not None else None,
        version=_optional_int(system, "Version"),
        task=_optional_int(system, "Task"),
        opcode=_optional_int(system, "Opcode"),
        keywords=_optional_text(system, "Keywords"),
        process_id=_to_int(execution.get("ProcessID")) if execution is not None else None,
        thread_id=_to_int(execution.get("ThreadID")) if execution is not None else None,
        user_sid=(security.get("UserID") or None) if security is not None else None,
        data=tuple(_event_fields(root)),
    )


def _event_fields(root: ET.Element) -> Iterator[tuple[str | None, str]]:
    event_data = root.find(f"{_NS}EventData")
    if event_data is not None:
        for item in event_data.findall(f"{_NS}Data"):
            yield item.get("Name"), item.text or ""
    user_data = root.find(f"{_NS}UserData")
    if user_data is not None:
        # UserData holds one provider-defined element; keep its simple (leaf) children.
        for container in user_data:
            for item in container:
                if len(item) == 0:
                    yield _local_name(item.tag), item.text or ""


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _optional_text(parent: ET.Element, name: str) -> str | None:
    element = parent.find(f"{_NS}{name}")
    text = (element.text or "").strip() if element is not None else ""
    return text or None


def _required_text(parent: ET.Element, name: str) -> str:
    text = _optional_text(parent, name)
    if text is None:
        raise EventParseError(f"event has no <{name}>")
    return text


def _to_int(value: str | None) -> int | None:
    if value is None or not value.strip():
        return None
    try:
        return int(value.strip(), 0) if value.strip().lower().startswith("0x") else int(value)
    except ValueError:
        return None


def _optional_int(parent: ET.Element, name: str) -> int | None:
    return _to_int(_optional_text(parent, name))


def _required_int(parent: ET.Element, name: str) -> int:
    value = _optional_int(parent, name)
    if value is None:
        raise EventParseError(f"event has no numeric <{name}>")
    return value
