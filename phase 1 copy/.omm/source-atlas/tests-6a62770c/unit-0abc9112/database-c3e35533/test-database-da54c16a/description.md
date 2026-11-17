# `tests/unit/database/test_database.py`

ملف Python: 96 سطراً. الوحدة: `tests.unit.database.test_database`.

وصف المصدر الأصلي:

> Database lifecycle, session factory and health check behavior without a server.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_RecordingEngine` | ClassDef | 17 | `__init__:20`, `dispose:23` |
| `_closed_local_port` | FunctionDef | 27 | — |
| `_recording_database` | FunctionDef | 34 | — |
| `test_context_manager_disposes_engine_on_exit` | AsyncFunctionDef | 42 | — |
| `test_context_manager_disposes_engine_when_body_raises` | AsyncFunctionDef | 51 | — |
| `test_dispose_is_idempotent` | AsyncFunctionDef | 61 | — |
| `test_session_factory_configuration` | AsyncFunctionDef | 68 | — |
| `test_health_check_reports_unreachable_database_without_raising` | AsyncFunctionDef | 74 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/database/__init__.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `socket` (السطر 4)
- `collections.abc` (السطر 5)
- `typing` (السطر 6)
- `pytest` (السطر 8)
- `sqlalchemy.ext.asyncio` (السطر 9)
- `packages.config` (السطر 11)
- `packages.database` (السطر 12)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `ca58d8961448a78335db814fa88cc442a1f03252c90334d7310a0f242ad1e3e0`.
