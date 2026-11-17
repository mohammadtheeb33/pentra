# `packages/redis/client.py`

ملف Python: 280 سطراً. الوحدة: `packages.redis.client`.

وصف المصدر الأصلي:

> Async Redis access: namespaced keys, expiring (and versioned) JSON values, windows, health.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `RedisUnavailableError` | ClassDef | 70 | — |
| `RedisHealth` | ClassDef | 75 | — |
| `WindowUsage` | ClassDef | 90 | — |
| `RedisConnection` | ClassDef | 98 | `get:101`, `set:105`, `delete:109`, `ping:113`, `eval:117`, `aclose:121` |
| `RedisClient` | ClassDef | 126 | `__init__:142`, `from_settings:158`, `key:175`, `get_json:186`, `set_json:191`, `set_json_versioned:200`, `delete:237`, `consume_window:241`, `health_check:258`, `close:268`, `_call:272` |
| `_elapsed_ms` | FunctionDef | 279 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `json` (السطر 4)
- `logging` (السطر 5)
- `re` (السطر 6)
- `time` (السطر 7)
- `collections.abc` (السطر 8)
- `dataclasses` (السطر 9)
- `typing` (السطر 10)
- `pydantic` (السطر 12)
- `redis.asyncio` (السطر 13)
- `redis.asyncio.retry` (السطر 14)
- `redis.backoff` (السطر 15)
- `redis.exceptions` (السطر 16)
- `redis.exceptions` (السطر 17)
- `redis.exceptions` (السطر 18)
- `packages.config` (السطر 20)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `10e2ccdf416b9ac345e12aa0412fa387357f20ac6f58804cd73f2cfcd703c87a`.
