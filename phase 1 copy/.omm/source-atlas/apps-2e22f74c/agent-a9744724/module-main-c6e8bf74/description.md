# `apps/agent/__main__.py`

ملف Python: 206 سطراً. الوحدة: `apps.agent.__main__`.

وصف المصدر الأصلي:

> Command-line interface of the endpoint agent: ``python -m apps.agent <command>``.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `main` | FunctionDef | 46 | — |
| `_serve` | AsyncFunctionDef | 78 | — |
| `_status` | FunctionDef | 91 | `collect:94` |
| `_interfaces` | FunctionDef | 127 | — |
| `_generate` | FunctionDef | 146 | — |
| `_parser` | FunctionDef | 170 | — |
| `_non_negative` | FunctionDef | 191 | — |
| `_positive` | FunctionDef | 198 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/agent.py`
- `apps/agent/collectors/__init__.py`
- `apps/agent/collectors/live_capture.py`
- `apps/agent/identity.py`
- `apps/agent/registration.py`
- `apps/agent/settings.py`
- `apps/agent/spool.py`
- `apps/agent/spool_crypto.py`
- `packages/config/__init__.py`
- `packages/events/canonical/__init__.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `argparse` (السطر 12)
- `asyncio` (السطر 13)
- `contextlib` (السطر 14)
- `json` (السطر 15)
- `logging` (السطر 16)
- `random` (السطر 17)
- `signal` (السطر 18)
- `sys` (السطر 19)
- `collections.abc` (السطر 20)
- `uuid` (السطر 21)
- `apps.agent.agent` (السطر 23)
- `apps.agent.collectors` (السطر 24)
- `apps.agent.identity` (السطر 25)
- `apps.agent.registration` (السطر 31)
- `apps.agent.settings` (السطر 32)
- `apps.agent.spool` (السطر 33)
- `apps.agent.spool_crypto` (السطر 34)
- `packages.config` (السطر 35)
- `packages.events.canonical` (السطر 36)
- `packages.observability` (السطر 37)
- `apps.agent.collectors.live_capture` (السطر 128)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `2390ca5599c6df3c3ef23bebf5436e7a1cf38d2729a82da5c0e09daa1e1e676d`.
