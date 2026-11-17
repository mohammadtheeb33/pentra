# `apps/api/routes/metrics.py`

ملف Python: 21 سطراً. الوحدة: `apps.api.routes.metrics`.

وصف المصدر الأصلي:

> Prometheus metrics endpoint (unauthenticated, like the probes; no secrets or ids).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `metrics` | AsyncFunctionDef | 19 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/services.py`
- `packages/observability/metrics.py`

## الواردات المصرح بها

- `typing` (السطر 3)
- `fastapi` (السطر 5)
- `apps.api.services` (السطر 7)
- `packages.observability.metrics` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `c8abf4d4eb5977d4c63de392313449a099e36201068b1f7ff3444aa41a6ef387`.
