# `packages/observability/metrics.py`

ملف Python: 74 سطراً. الوحدة: `packages.observability.metrics`.

وصف المصدر الأصلي:

> Prometheus metrics: per-service registries and HTTP request instrumentation.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `render` | FunctionDef | 19 | — |
| `HttpMetrics` | ClassDef | 24 | `__init__:27` |
| `HttpMetricsMiddleware` | ClassDef | 43 | `__init__:50`, `__call__:54` |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `time` (السطر 8)
- `typing` (السطر 9)
- `prometheus_client` (السطر 11)
- `prometheus_client` (السطر 12)
- `starlette.types` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `7a03edb7a462d67cc1302dc1ee748de3f4edde0e0898990988c47d9d1610b1a4`.
