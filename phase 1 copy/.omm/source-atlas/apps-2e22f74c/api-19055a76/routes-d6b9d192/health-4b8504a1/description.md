# `apps/api/routes/health.py`

ملف Python: 42 سطراً. الوحدة: `apps.api.routes.health`.

وصف المصدر الأصلي:

> Liveness and readiness probes (unauthenticated, for orchestrators).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `health` | AsyncFunctionDef | 19 | — |
| `ready` | AsyncFunctionDef | 34 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/schemas.py`
- `apps/api/services.py`

## الواردات المصرح بها

- `typing` (السطر 3)
- `fastapi` (السطر 5)
- `fastapi.responses` (السطر 6)
- `apps.api.schemas` (السطر 8)
- `apps.api.services` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `e21cd443f58b60d0f928332e506d356b424d3eca54fa9d076276669f1eb16030`.
