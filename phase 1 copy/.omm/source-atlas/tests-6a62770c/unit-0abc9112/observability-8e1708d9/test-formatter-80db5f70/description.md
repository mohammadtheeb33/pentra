# `tests/unit/observability/test_formatter.py`

ملف Python: 138 سطراً. الوحدة: `tests.unit.observability.test_formatter`.

وصف المصدر الأصلي:

> JSON log schema, correlation fields and secret safety of the formatter.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_every_standard_field_is_present_in_order` | FunctionDef | 15 | — |
| `test_timestamp_is_utc_iso8601_with_milliseconds` | FunctionDef | 31 | — |
| `test_correlation_fields_come_from_the_log_context` | FunctionDef | 38 | — |
| `test_extra_fields_override_context_and_are_included` | FunctionDef | 54 | — |
| `test_fixed_fields_cannot_be_overridden` | FunctionDef | 75 | — |
| `test_each_record_is_a_single_line` | FunctionDef | 86 | — |
| `test_unserializable_extras_are_stringified` | FunctionDef | 93 | — |
| `test_exceptions_are_structured_and_scrubbed` | FunctionDef | 103 | — |
| `test_secrets_never_reach_the_output` | FunctionDef | 118 | — |

## الاعتماديات المحلية المباشرة

- `packages/observability/__init__.py`
- `tests/unit/log_capture.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `re` (السطر 4)
- `pydantic` (السطر 6)
- `packages.observability` (السطر 8)
- `tests.unit.log_capture` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `881af712ffcc6161a78295de9b9f3b9d72b5cf39aaf6b030370275a1153ee71c`.
