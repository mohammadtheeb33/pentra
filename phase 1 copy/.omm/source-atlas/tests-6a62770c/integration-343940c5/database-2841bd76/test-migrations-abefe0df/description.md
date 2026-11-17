# `tests/integration/database/test_migrations.py`

ملف Python: 59 سطراً. الوحدة: `tests.integration.database.test_migrations`.

وصف المصدر الأصلي:

> Alembic migrations run end to end against real PostgreSQL.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_upgrade_head_creates_the_adis_schema` | AsyncFunctionDef | 22 | — |
| `test_migrations_refuse_a_connection_defaulting_to_the_adis_schema` | AsyncFunctionDef | 37 | `upgrade:50` |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/database/__init__.py`
- `tests/integration/database/conftest.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `pathlib` (السطر 4)
- `pytest` (السطر 6)
- `alembic` (السطر 7)
- `alembic.config` (السطر 8)
- `sqlalchemy` (السطر 9)
- `sqlalchemy.engine` (السطر 10)
- `sqlalchemy.ext.asyncio` (السطر 11)
- `packages.config` (السطر 13)
- `packages.database` (السطر 14)
- `tests.integration.database.conftest` (السطر 15)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `09c1c089e1c3e568a77f9385471b60a512f93ed991911fec0e9cda991a238b91`.
