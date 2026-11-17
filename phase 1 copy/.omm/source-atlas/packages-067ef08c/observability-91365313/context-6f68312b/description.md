# `packages/observability/context.py`

ملف Python: 131 سطراً. الوحدة: `packages.observability.context`.

وصف المصدر الأصلي:

> Correlation context (request, trace, event, host and threat ids) for logs and events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `LogContext` | ClassDef | 37 | — |
| `new_trace_id` | FunctionDef | 47 | — |
| `new_request_id` | FunctionDef | 52 | — |
| `is_valid_trace_id` | FunctionDef | 57 | — |
| `is_valid_request_id` | FunctionDef | 62 | — |
| `trace_id_from_traceparent` | FunctionDef | 70 | — |
| `current_log_context` | FunctionDef | 81 | — |
| `current_request_id` | FunctionDef | 92 | — |
| `current_trace_id` | FunctionDef | 97 | — |
| `log_context` | FunctionDef | 103 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `re` (السطر 8)
- `secrets` (السطر 9)
- `collections.abc` (السطر 10)
- `contextlib` (السطر 11)
- `contextvars` (السطر 12)
- `dataclasses` (السطر 13)
- `typing` (السطر 14)
- `uuid` (السطر 15)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `2bac1b83c3935543dd34be3b8cd35d6f29986336e035f7a6e73263942260be67`.
