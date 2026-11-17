# `tests/integration/redis/conftest.py`

ملف Python: 47 سطراً. الوحدة: `tests.integration.redis.conftest`.

وصف المصدر الأصلي:

> Integration fixtures backed by a real Redis.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `redis_settings` | FunctionDef | 23 | — |
| `redis_client` | AsyncFunctionDef | 34 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/redis/__init__.py`
- `tests/services.py`

## الواردات المصرح بها

- `collections.abc` (السطر 8)
- `pathlib` (السطر 9)
- `uuid` (السطر 10)
- `pytest` (السطر 12)
- `redis.asyncio` (السطر 13)
- `packages.config` (السطر 15)
- `packages.redis` (السطر 16)
- `tests.services` (السطر 17)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `74953e4f15daeeb4556a7a52d3f1dc1da790735cc72d56a903e295f4c4cd70d3`.
