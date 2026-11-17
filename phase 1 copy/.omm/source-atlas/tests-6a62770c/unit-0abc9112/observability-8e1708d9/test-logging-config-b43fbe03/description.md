# `tests/unit/observability/test_logging_config.py`

ملف Python: 68 سطراً. الوحدة: `tests.unit.observability.test_logging_config`.

وصف المصدر الأصلي:

> Process-wide logging configuration.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `restore_root_logger` | FunctionDef | 19 | — |
| `_structured_handlers` | FunctionDef | 33 | — |
| `test_emits_json_with_service_and_environment_from_settings` | FunctionDef | 37 | — |
| `test_applies_log_level` | FunctionDef | 49 | — |
| `test_is_idempotent` | FunctionDef | 59 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `io` (السطر 3)
- `json` (السطر 4)
- `logging` (السطر 5)
- `collections.abc` (السطر 6)
- `pytest` (السطر 8)
- `packages.config` (السطر 10)
- `packages.observability` (السطر 11)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `100f769c414b8ef7feeb6b876eb76a941427ebb24e832c0a432e7725633e16aa`.
