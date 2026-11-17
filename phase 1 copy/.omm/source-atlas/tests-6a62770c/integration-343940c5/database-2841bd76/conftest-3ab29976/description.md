# `tests/integration/database/conftest.py`

ملف Python: 75 سطراً. الوحدة: `tests.integration.database.conftest`.

وصف المصدر الأصلي:

> Integration fixtures backed by a real, disposable PostgreSQL database.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `alembic_config` | FunctionDef | 26 | — |
| `database_settings` | FunctionDef | 35 | — |
| `database` | AsyncFunctionDef | 45 | — |
| `scratch_table` | AsyncFunctionDef | 54 | — |
| `migrated_database` | AsyncFunctionDef | 69 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/database/__init__.py`
- `tests/services.py`

## الواردات المصرح بها

- `asyncio` (السطر 8)
- `collections.abc` (السطر 9)
- `pathlib` (السطر 10)
- `uuid` (السطر 11)
- `pytest` (السطر 13)
- `alembic` (السطر 14)
- `alembic.config` (السطر 15)
- `sqlalchemy` (السطر 16)
- `packages.config` (السطر 18)
- `packages.database` (السطر 19)
- `tests.services` (السطر 20)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `43cd844b01dabe863420ffb12721ff330c0cd1eb20f1bf1406fe0414fbd51201`.
