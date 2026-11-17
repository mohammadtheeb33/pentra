# `packages/observability/health_server.py`

ملف Python: 149 سطراً. الوحدة: `packages.observability.health_server`.

وصف المصدر الأصلي:

> A minimal HTTP listener for the health, readiness and metrics of worker services.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `HttpResult` | ClassDef | 30 | — |
| `HealthServer` | ClassDef | 41 | `__init__:48`, `port:65`, `start:72`, `stop:82`, `_handle:89`, `_dispatch:111` |
| `_read_request` | AsyncFunctionDef | 135 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `asyncio` (السطر 13)
- `contextlib` (السطر 14)
- `logging` (السطر 15)
- `collections.abc` (السطر 16)
- `dataclasses` (السطر 17)
- `http` (السطر 18)
- `typing` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `9bbfb78aab8400307fe82236816b025035778a8de897575e1e7c152e8978eac7`.
