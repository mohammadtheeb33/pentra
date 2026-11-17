# `tests/unit/database/test_models.py`

ملف Python: 117 سطراً. الوحدة: `tests.unit.database.test_models`.

وصف المصدر الأصلي:

> ORM model definitions of the first ADIS tables.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_table` | FunctionDef | 11 | — |
| `_nullable` | FunctionDef | 17 | — |
| `test_agents_table` | FunctionDef | 21 | — |
| `test_agent_vocabularies_are_constrained` | FunctionDef | 41 | — |
| `test_security_events_table` | FunctionDef | 54 | — |
| `test_agent_foreign_key_sets_null_on_delete` | FunctionDef | 74 | — |
| `test_indexes_are_few_and_retention_friendly` | FunctionDef | 84 | — |
| `test_record_rebuilds_the_canonical_event` | FunctionDef | 113 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/models/__init__.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `sqlalchemy` (السطر 3)
- `sqlalchemy.dialects.postgresql` (السطر 4)
- `packages.database.models` (السطر 6)
- `packages.events.canonical` (السطر 7)
- `tests.unit.events.canonical.samples` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `4d8bd9d2da31e7c3af12483d459f183655e6f11cf33fc975faa0b66f8118d50a`.
