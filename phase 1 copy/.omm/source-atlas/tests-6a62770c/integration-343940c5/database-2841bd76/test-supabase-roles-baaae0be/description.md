# `tests/integration/database/test_supabase_roles.py`

ملف Python: 94 سطراً. الوحدة: `tests.integration.database.test_supabase_roles`.

وصف المصدر الأصلي:

> Supabase fidelity: the Data API roles can never reach the ``adis`` schema.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `api_roles` | AsyncFunctionDef | 31 | — |
| `test_api_roles_have_no_privilege_on_adis` | AsyncFunctionDef | 47 | — |
| `test_row_level_security_backs_up_the_missing_grants` | AsyncFunctionDef | 66 | — |
| `test_api_roles_cannot_read_stored_events` | AsyncFunctionDef | 81 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/__init__.py`
- `packages/database/models/__init__.py`
- `packages/database/repositories/__init__.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `os` (السطر 9)
- `typing` (السطر 10)
- `pytest` (السطر 12)
- `sqlalchemy` (السطر 13)
- `sqlalchemy.exc` (السطر 14)
- `packages.database` (السطر 16)
- `packages.database.repositories` (السطر 17)
- `packages.events.canonical` (السطر 18)
- `tests.unit.events.canonical.samples` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `3019cf645f40fe6d787b45cdf632b8a1a9bfbef8f86ae59cccb4e0ad3afdcbff`.
