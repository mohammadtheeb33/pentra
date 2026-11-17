# `tests/unit/database/test_schema_migration.py`

ملف Python: 126 سطراً. الوحدة: `tests.unit.database.test_schema_migration`.

وصف المصدر الأصلي:

> The migration and the ORM models describe the same schema (checked without a database).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_offline_sql` | FunctionDef | 31 | — |
| `_normalize` | FunctionDef | 43 | — |
| `_table_lines` | FunctionDef | 47 | — |
| `_index_statements` | FunctionDef | 66 | — |
| `upgrade_sql` | FunctionDef | 75 | — |
| `_model_ddl` | FunctionDef | 79 | — |
| `test_migration_creates_exactly_the_model_tables` | FunctionDef | 91 | — |
| `test_migration_creates_exactly_the_model_indexes` | FunctionDef | 103 | — |
| `test_row_level_security_is_enabled` | FunctionDef | 108 | — |
| `test_downgrade_drops_every_table` | FunctionDef | 113 | — |
| `test_single_head_revision` | FunctionDef | 120 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/__init__.py`
- `packages/database/models/__init__.py`

## الواردات المصرح بها

- `io` (السطر 8)
- `re` (السطر 9)
- `pathlib` (السطر 10)
- `pytest` (السطر 12)
- `alembic` (السطر 13)
- `alembic.config` (السطر 14)
- `sqlalchemy.dialects` (السطر 15)
- `sqlalchemy.schema` (السطر 16)
- `packages.database` (السطر 18)
- `alembic.script` (السطر 124)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `73ee973fe665528b9a6b37fdaf12b5cffdeb33c051eeb0c27401c405aefcc613`.
