# `packages/database/migrations/env.py`

ملف Python: 108 سطراً. الوحدة: `packages.database.migrations.env`.

وصف المصدر الأصلي:

> Alembic environment for the ADIS application schema.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `include_name` | FunctionDef | 37 | — |
| `_run_migrations` | FunctionDef | 46 | — |
| `run_migrations_offline` | FunctionDef | 78 | — |
| `_run_async_migrations` | AsyncFunctionDef | 83 | — |
| `run_migrations_online` | FunctionDef | 93 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/database/__init__.py`
- `packages/database/models/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 12)
- `logging.config` (السطر 13)
- `alembic` (السطر 15)
- `alembic.runtime.environment` (السطر 16)
- `sqlalchemy.engine` (السطر 17)
- `sqlalchemy.schema` (السطر 18)
- `packages.config` (السطر 20)
- `packages.database` (السطر 21)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `e4a808ad1c22f4c06ee2c4849fa1d689b011614eb0ed133a25baabf47fc6c8ad`.
