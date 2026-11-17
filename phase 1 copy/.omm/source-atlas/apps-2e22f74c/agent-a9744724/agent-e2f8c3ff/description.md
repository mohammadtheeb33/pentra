# `apps/agent/agent.py`

ملف Python: 438 سطراً. الوحدة: `apps.agent.agent`.

وصف المصدر الأصلي:

> Agent runtime: collectors feed the spool, the batcher drains it to the server.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `SpoolSink` | ClassDef | 53 | `__init__:60`, `submit:68`, `checkpoint:81`, `_append:85` |
| `Agent` | ClassDef | 107 | `__init__:110`, `from_settings:132`, `run:187`, `_run:193`, `close:230`, `__aenter__:235`, `__aexit__:238`, `_supervise:246`, `_final_flush:261` |
| `build_collectors` | FunctionDef | 272 | — |
| `_windows_collectors` | FunctionDef | 299 | — |
| `_network_collectors` | FunctionDef | 347 | — |
| `_syslog_and_syscall_collectors` | FunctionDef | 399 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/backoff.py`
- `apps/agent/batcher.py`
- `apps/agent/client.py`
- `apps/agent/collectors/__init__.py`
- `apps/agent/identity.py`
- `apps/agent/registration.py`
- `apps/agent/settings.py`
- `apps/agent/spool.py`
- `apps/agent/spool_crypto.py`
- `packages/config/__init__.py`
- `packages/events/canonical/__init__.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `logging` (السطر 4)
- `collections.abc` (السطر 5)
- `datetime` (السطر 6)
- `importlib.metadata` (السطر 7)
- `pathlib` (السطر 8)
- `types` (السطر 9)
- `typing` (السطر 10)
- `httpx2` (السطر 12)
- `apps.agent.backoff` (السطر 14)
- `apps.agent.batcher` (السطر 15)
- `apps.agent.client` (السطر 16)
- `apps.agent.collectors` (السطر 17)
- `apps.agent.identity` (السطر 38)
- `apps.agent.registration` (السطر 39)
- `apps.agent.settings` (السطر 40)
- `apps.agent.spool` (السطر 41)
- `apps.agent.spool_crypto` (السطر 42)
- `packages.config` (السطر 43)
- `packages.events.canonical` (السطر 44)
- `packages.observability` (السطر 45)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `c46e93dc3e3a024e718e10d967491fae7bd624b111d79a1726dcabd5b5ce5b3f`.
