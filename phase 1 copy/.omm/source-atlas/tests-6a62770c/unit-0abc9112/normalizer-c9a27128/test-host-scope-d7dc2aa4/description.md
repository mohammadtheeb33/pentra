# `tests/unit/normalizer/test_host_scope.py`

ملف Python: 63 سطراً. الوحدة: `tests.unit.normalizer.test_host_scope`.

وصف المصدر الأصلي:

> The API's host scope travels with every event and cannot be supplied by a producer.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_block` | FunctionDef | 13 | — |
| `test_the_api_host_scope_is_recorded` | FunctionDef | 27 | — |
| `test_an_unknown_scope_is_left_out` | FunctionDef | 34 | — |
| `test_a_producer_cannot_claim_a_scope_in_the_event` | FunctionDef | 41 | — |
| `test_the_scope_is_forwarded_with_the_normalized_record` | FunctionDef | 50 | — |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/normalization.py`
- `packages/kafka/__init__.py`
- `tests/unit/events/canonical/samples.py`
- `tests/unit/normalizer/fakes.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `pytest` (السطر 5)
- `apps.normalizer.normalization` (السطر 7)
- `packages.kafka` (السطر 8)
- `tests.unit.events.canonical.samples` (السطر 9)
- `tests.unit.normalizer.fakes` (السطر 10)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `ec3451bd6252d0083d9aba54d5a381fca4b3bd501d0ead43cb745775a9a2d74e`.
