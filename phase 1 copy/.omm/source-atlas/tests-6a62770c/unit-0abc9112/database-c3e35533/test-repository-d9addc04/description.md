# `tests/unit/database/test_repository.py`

ملف Python: 83 سطراً. الوحدة: `tests.unit.database.test_repository`.

وصف المصدر الأصلي:

> Repository base class: delegation to the session, and no transaction control.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_TestBase` | ClassDef | 12 | — |
| `Widget` | ClassDef | 16 | — |
| `WidgetRepository` | ClassDef | 24 | — |
| `session` | FunctionDef | 31 | — |
| `test_get_delegates_to_session` | AsyncFunctionDef | 36 | — |
| `test_add_stages_entity` | FunctionDef | 44 | — |
| `test_delete_and_flush_delegate_to_session` | AsyncFunctionDef | 51 | — |
| `test_repository_never_controls_the_transaction` | AsyncFunctionDef | 62 | — |
| `test_session_property` | FunctionDef | 74 | — |
| `test_repository_without_model_is_rejected` | FunctionDef | 78 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/__init__.py`

## الواردات المصرح بها

- `unittest.mock` (السطر 3)
- `pytest` (السطر 5)
- `sqlalchemy.ext.asyncio` (السطر 6)
- `sqlalchemy.orm` (السطر 7)
- `packages.database` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `45a7414b71ab638f89fe3604f159fc296dd669dd210babb164651f1900df773b`.
