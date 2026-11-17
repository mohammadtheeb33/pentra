# `tests/unit/observability/test_redaction.py`

ملف Python: 148 سطراً. الوحدة: `tests.unit.observability.test_redaction`.

وصف المصدر الأصلي:

> Secret redaction by key and by value.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_sensitive_keys` | FunctionDef | 38 | — |
| `test_non_sensitive_keys` | FunctionDef | 60 | — |
| `test_secrets_are_scrubbed_from_text` | FunctionDef | 87 | — |
| `test_ordinary_text_is_unchanged` | FunctionDef | 105 | — |
| `test_redaction_is_idempotent` | FunctionDef | 109 | — |
| `test_nested_structures_are_redacted_by_key_and_value` | FunctionDef | 115 | — |
| `test_unknown_objects_are_rendered_and_scrubbed` | FunctionDef | 135 | — |
| `test_deep_structures_are_summarized` | FunctionDef | 143 | — |

## الاعتماديات المحلية المباشرة

- `packages/observability/__init__.py`

## الواردات المصرح بها

- `pytest` (السطر 3)
- `pydantic` (السطر 4)
- `packages.observability` (السطر 6)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `09d340d060f74e0846e1f8a69a16eab163fd495846672a61f0900747c9befba9`.
