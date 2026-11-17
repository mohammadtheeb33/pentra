# `tests/unit/observability/test_log_extra_keys.py`

ملف Python: 48 سطراً. الوحدة: `tests.unit.observability.test_log_extra_keys`.

وصف المصدر الأصلي:

> Guard: structured log fields must not collide with ``LogRecord`` attributes.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_extra_keys` | FunctionDef | 27 | — |
| `test_sources_are_scanned` | FunctionDef | 40 | — |
| `test_no_reserved_log_record_keys` | FunctionDef | 45 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `ast` (السطر 8)
- `logging` (السطر 9)
- `pathlib` (السطر 10)
- `pytest` (السطر 12)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `02665485ad2108065af001c23a50685294cd042819cceea691dd1b4f1726c195`.
