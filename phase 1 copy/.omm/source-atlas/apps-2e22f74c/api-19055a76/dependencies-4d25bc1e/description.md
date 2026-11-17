# `apps/api/dependencies.py`

ملف Python: 98 سطراً. الوحدة: `apps.api.dependencies`.

وصف المصدر الأصلي:

> Request-level guards: authentication, rate limiting and bounded body reading.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `require_client` | AsyncFunctionDef | 20 | — |
| `enforce_rate_limit` | AsyncFunctionDef | 44 | — |
| `read_json_body` | AsyncFunctionDef | 65 | — |
| `_too_large` | FunctionDef | 95 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/auth.py`
- `apps/api/errors.py`
- `apps/api/services.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `math` (السطر 4)
- `typing` (السطر 5)
- `fastapi` (السطر 7)
- `fastapi.security` (السطر 8)
- `pydantic_core` (السطر 9)
- `apps.api.auth` (السطر 11)
- `apps.api.errors` (السطر 12)
- `apps.api.services` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `1885e72cec97e5a033fc1376aa8b8da93c6705fb89c0b07d6a5c6eb46aea1601`.
