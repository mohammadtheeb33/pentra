# `tests/unit/kafka/test_dead_letter.py`

ملف Python: 61 سطراً. الوحدة: `tests.unit.kafka.test_dead_letter`.

وصف المصدر الأصلي:

> Dead-letter record format and publisher.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_publish_preserves_value_key_and_headers_and_adds_failure_context` | AsyncFunctionDef | 18 | — |
| `test_error_message_is_truncated` | AsyncFunctionDef | 48 | — |
| `test_parsing_a_regular_record_is_rejected` | FunctionDef | 59 | — |

## الاعتماديات المحلية المباشرة

- `packages/kafka/__init__.py`
- `tests/unit/kafka/fakes.py`

## الواردات المصرح بها

- `pytest` (السطر 3)
- `packages.kafka` (السطر 5)
- `tests.unit.kafka.fakes` (السطر 6)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `33b0d35f0e69ddede57959c191a979a55230185c19ed9e02096af1c20460431d`.
