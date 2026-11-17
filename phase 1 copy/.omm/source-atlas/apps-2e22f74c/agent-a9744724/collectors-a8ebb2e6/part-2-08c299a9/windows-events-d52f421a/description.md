# `apps/agent/collectors/windows_events.py`

ملف Python: 740 سطراً. الوحدة: `apps.agent.collectors.windows_events`.

وصف المصدر الأصلي:

> Windows Event Log collection: System and Application channels (system logs).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `EventParseError` | ClassDef | 128 | — |
| `ChannelUnavailableError` | ClassDef | 132 | `__init__:135` |
| `WindowsEvent` | ClassDef | 143 | `fields:161` |
| `RawEvent` | ClassDef | 171 | — |
| `EventSource` | ClassDef | 178 | `newest_record_id:181`, `oldest_record_id:185`, `first_record_id_since:189`, `read_after:193` |
| `WindowsEventLogReader` | ClassDef | 200 | `__init__:203`, `newest_record_id:214`, `oldest_record_id:218`, `first_record_id_since:222`, `read_after:227`, `_first_record_id:243`, `_query:247`, `_next:255`, `_render:261`, `_message:267` |
| `after_record_xpath` | FunctionDef | 288 | — |
| `_unavailable` | FunctionDef | 301 | — |
| `record_id_hint` | FunctionDef | 319 | — |
| `parse_system_time` | FunctionDef | 325 | — |
| `parse_event_xml` | FunctionDef | 336 | — |
| `_event_fields` | FunctionDef | 374 | — |
| `_optional_text` | FunctionDef | 387 | — |
| `_required_text` | FunctionDef | 393 | — |
| `_to_int` | FunctionDef | 400 | — |
| `_required_int` | FunctionDef | 410 | — |
| `level_name` | FunctionDef | 420 | — |
| `windows_event_id` | FunctionDef | 425 | — |
| `is_secret_key` | FunctionDef | 434 | — |
| `truncate` | FunctionDef | 442 | — |
| `safe_event_fields` | FunctionDef | 447 | — |
| `windows_metadata` | FunctionDef | 475 | — |
| `EventMapper` | ClassDef | 496 | `channels:500`, `event_ids:504`, `select:508`, `to_events:512` |
| `SystemLogRules` | ClassDef | 518 | — |
| `SystemEventMapper` | ClassDef | 528 | `__init__:531`, `channels:536`, `event_ids:540`, `select:544`, `to_events:553` |
| `EventLogCollector` | ClassDef | 588 | `__init__:591`, `name:613`, `run:617`, `poll:623`, `_poll_channel:645`, `_mapped:678`, `_checkpoint:695`, `_first_run:704`, `_continuity:719`, `_key:739` |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `packages/events/canonical/__init__.py`
- `packages/events/validation.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 22)
- `logging` (السطر 23)
- `re` (السطر 24)
- `time` (السطر 25)
- `xml.etree.ElementTree` (السطر 26)
- `collections.abc` (السطر 27)
- `dataclasses` (السطر 28)
- `datetime` (السطر 29)
- `typing` (السطر 30)
- `uuid` (السطر 31)
- `pydantic` (السطر 33)
- `apps.agent.collectors.base` (السطر 35)
- `packages.events.canonical` (السطر 36)
- `packages.events.validation` (السطر 37)
- `packages.observability` (السطر 38)
- `pywintypes` (السطر 205)
- `win32evtlog` (السطر 206)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `7cd780375639c6198a31f1c0af0445274d2785f783ecc0bd9b3799f49516a0a3`.
