# `tests/unit/api/test_ingestion_validation.py`

ملف Python: 52 سطراً. الوحدة: `tests.unit.api.test_ingestion_validation`.

وصف المصدر الأصلي:

> Ingestion input validation: values JSON can smuggle in are refused and never stored.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_non_finite_numbers_are_refused` | FunctionDef | 14 | — |
| `test_malformed_fields_are_refused_without_echo` | FunctionDef | 47 | — |

## الاعتماديات المحلية المباشرة

- `tests/unit/api/fakes.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `pytest` (السطر 5)
- `tests.unit.api.fakes` (السطر 7)
- `tests.unit.events.canonical.samples` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `87e723cb6c690118802aaca94e3ffef899b73f82360ae5a2f650cbb25e8a1506`.
