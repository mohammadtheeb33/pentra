# `tests/unit/database/test_engine.py`

ملف Python: 108 سطراً. الوحدة: `tests.unit.database.test_engine`.

وصف المصدر الأصلي:

> Engine construction: driver, pooling strategies and secret safety.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_connect_args` | FunctionDef | 16 | — |
| `test_async_database_url_uses_asyncpg_driver` | FunctionDef | 23 | — |
| `test_async_database_url_masks_password` | FunctionDef | 38 | — |
| `test_pooled_engine_options` | FunctionDef | 45 | — |
| `test_transaction_pooler_engine_options` | FunctionDef | 72 | — |
| `test_create_database_engine_builds_pooled_engine` | AsyncFunctionDef | 89 | — |
| `test_create_database_engine_uses_null_pool_behind_transaction_pooler` | AsyncFunctionDef | 101 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/database/__init__.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `pytest` (السطر 5)
- `sqlalchemy` (السطر 6)
- `sqlalchemy.ext.asyncio` (السطر 7)
- `sqlalchemy.pool` (السطر 8)
- `packages.config` (السطر 10)
- `packages.database` (السطر 11)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `a602f823f55f33ddce08c13e5b8b236a1f88e60b553d6a826287868ed8b3dcae`.
