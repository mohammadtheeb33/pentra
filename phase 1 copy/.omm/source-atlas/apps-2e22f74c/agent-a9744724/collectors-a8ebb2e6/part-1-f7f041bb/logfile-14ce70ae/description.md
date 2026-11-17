# `apps/agent/collectors/logfile.py`

ملف Python: 165 سطراً. الوحدة: `apps.agent.collectors.logfile`.

وصف المصدر الأصلي:

> Application and system log file collector.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `LogFileCollector` | ClassDef | 57 | `__init__:62`, `run:79`, `poll:85`, `_poll_file:92`, `_stored:130`, `_event:137` |
| `_severity` | FunctionDef | 157 | — |
| `_key` | FunctionDef | 164 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/base.py`
- `apps/agent/collectors/tail.py`
- `packages/events/canonical/__init__.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 22)
- `logging` (السطر 23)
- `re` (السطر 24)
- `collections.abc` (السطر 25)
- `dataclasses` (السطر 26)
- `datetime` (السطر 27)
- `pathlib` (السطر 28)
- `typing` (السطر 29)
- `uuid` (السطر 30)
- `apps.agent.collectors.base` (السطر 32)
- `apps.agent.collectors.tail` (السطر 33)
- `packages.events.canonical` (السطر 34)
- `packages.observability` (السطر 35)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `143bdaa80b9ebab55addbeb91fbff65faf450d30a5d534038b6380b2fb1aac76`.
