# `packages/observability/asgi.py`

ملف Python: 160 سطراً. الوحدة: `packages.observability.asgi`.

وصف المصدر الأصلي:

> Request correlation for FastAPI (any ASGI application).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `RequestContextMiddleware` | ClassDef | 35 | `__init__:54`, `__call__:74`, `_log_access:116` |
| `_default_error_body` | FunctionDef | 140 | — |
| `_internal_error_response` | FunctionDef | 144 | — |
| `get_request_id` | AsyncFunctionDef | 158 | — |

## الاعتماديات المحلية المباشرة

- `packages/observability/context.py`

## الواردات المصرح بها

- `logging` (السطر 9)
- `time` (السطر 10)
- `collections.abc` (السطر 11)
- `typing` (السطر 12)
- `starlette.datastructures` (السطر 14)
- `starlette.types` (السطر 15)
- `packages.observability.context` (السطر 17)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `8ac45873d25adc21869a0dfa439f163bb1f3025663011d4be5e2fb7adbe85077`.
