# `tests/unit/agent/fakes.py`

ملف Python: 157 سطراً. الوحدة: `tests.unit.agent.fakes`.

وصف المصدر الأصلي:

> Test doubles for the endpoint agent.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `make_identity` | FunctionDef | 27 | — |
| `make_context` | FunctionDef | 41 | — |
| `agent_settings` | FunctionDef | 46 | — |
| `spooled_payload` | FunctionDef | 61 | — |
| `delivered` | FunctionDef | 67 | — |
| `ScriptedSender` | ClassDef | 82 | `send_batch:89`, `send_event:93`, `_reply:97`, `sent_ids:103` |
| `MemorySink` | ClassDef | 109 | `submit:116`, `checkpoint:123` |
| `open_spool` | FunctionDef | 127 | — |
| `wait_until` | AsyncFunctionDef | 137 | — |
| `run_agent_until` | AsyncFunctionDef | 148 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/agent.py`
- `apps/agent/client.py`
- `apps/agent/collectors/__init__.py`
- `apps/agent/identity.py`
- `apps/agent/settings.py`
- `apps/agent/spool.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `json` (السطر 4)
- `collections.abc` (السطر 5)
- `dataclasses` (السطر 6)
- `pathlib` (السطر 7)
- `uuid` (السطر 8)
- `apps.agent.agent` (السطر 10)
- `apps.agent.client` (السطر 11)
- `apps.agent.collectors` (السطر 12)
- `apps.agent.identity` (السطر 13)
- `apps.agent.settings` (السطر 14)
- `apps.agent.spool` (السطر 15)
- `packages.events.canonical` (السطر 16)
- `tests.unit.events.canonical.samples` (السطر 21)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `00d74f16a9811eaac8c447e21933cb02c711090db43e11c61f8eb0f40037635b`.
