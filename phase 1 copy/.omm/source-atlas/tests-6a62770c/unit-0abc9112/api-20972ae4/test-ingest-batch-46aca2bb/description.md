# `tests/unit/api/test_ingest_batch.py`

ملف Python: 128 سطراً. الوحدة: `tests.unit.api.test_ingest_batch`.

وصف المصدر الأصلي:

> POST /api/v1/events/batch.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_valid_batch_is_enqueued` | FunctionDef | 14 | — |
| `test_invalid_events_are_reported_by_index_and_the_rest_enqueued` | FunctionDef | 30 | — |
| `test_batch_with_no_valid_event_is_unprocessable` | FunctionDef | 48 | — |
| `test_empty_batch_is_rejected` | FunctionDef | 61 | — |
| `test_batch_size_is_configurable` | FunctionDef | 68 | — |
| `test_malformed_batch_bodies_are_rejected` | FunctionDef | 87 | — |
| `test_repeated_events_are_published_once` | FunctionDef | 94 | — |
| `test_rate_limit_is_charged_per_event` | FunctionDef | 104 | — |
| `test_rate_limits_are_per_client` | FunctionDef | 120 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/rate_limit.py`
- `tests/unit/api/fakes.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `uuid` (السطر 3)
- `pytest` (السطر 5)
- `apps.api.rate_limit` (السطر 7)
- `tests.unit.api.fakes` (السطر 8)
- `tests.unit.events.canonical.samples` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `139f94a48f6164d4fc2846895f21843770cb9adb366a788b6b358ca488d80bcd`.
