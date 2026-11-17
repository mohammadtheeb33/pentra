# `packages/events/envelope.py`

ملف Python: 71 سطراً. الوحدة: `packages.events.envelope`.

وصف المصدر الأصلي:

> Event envelope: the metadata every ADIS event carries, whatever the transport.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_utc_now` | FunctionDef | 25 | — |
| `_inherited_or_new_trace_id` | FunctionDef | 29 | — |
| `EventEnvelope` | ClassDef | 34 | `_normalize_to_utc:63`, `_reject_all_zero_trace_id:68` |

## الاعتماديات المحلية المباشرة

- `packages/observability/context.py`

## الواردات المصرح بها

- `datetime` (السطر 3)
- `typing` (السطر 4)
- `uuid` (السطر 5)
- `pydantic` (السطر 7)
- `pydantic_core` (السطر 8)
- `packages.observability.context` (السطر 10)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `4e42730dd1f83b55ab60e3c6584d270aa19a1eff9a64288a8b054b16ed096198`.
