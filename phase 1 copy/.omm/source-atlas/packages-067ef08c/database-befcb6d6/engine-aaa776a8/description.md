# `packages/database/engine.py`

ملف Python: 95 سطراً. الوحدة: `packages.database.engine`.

وصف المصدر الأصلي:

> Async SQLAlchemy engine for Supabase PostgreSQL (asyncpg driver).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `async_database_url` | FunctionDef | 17 | — |
| `engine_options` | FunctionDef | 26 | — |
| `create_database_engine` | FunctionDef | 67 | — |
| `_unique_prepared_statement_name` | FunctionDef | 94 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `typing` (السطر 4)
- `uuid` (السطر 5)
- `sqlalchemy` (السطر 7)
- `sqlalchemy.ext.asyncio` (السطر 8)
- `packages.config` (السطر 10)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `ff3db3c0fb17a5b7a5aa221cce7621803f29f0114455b3bf4ac69cedcfc0906a`.
