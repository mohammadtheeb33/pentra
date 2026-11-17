# `apps/api/app.py`

ملف Python: 160 سطراً. الوحدة: `apps.api.app`.

وصف المصدر الأصلي:

> Application factory of the ingestion API.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `IngestionApi` | ClassDef | 43 | `__init__:46`, `openapi:50` |
| `create_app` | FunctionDef | 59 | `lifespan:106` |
| `_canonical_schemas` | FunctionDef | 139 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/auth.py`
- `apps/api/errors.py`
- `apps/api/metrics.py`
- `apps/api/publisher.py`
- `apps/api/rate_limit.py`
- `apps/api/routes/__init__.py`
- `apps/api/routes/events.py`
- `apps/api/routes/health.py`
- `apps/api/routes/metrics.py`
- `apps/api/services.py`
- `apps/api/settings.py`
- `packages/events/canonical/__init__.py`
- `packages/events/canonical/v1.py`
- `packages/observability/__init__.py`
- `packages/observability/metrics.py`
- `packages/redis/__init__.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `collections.abc` (السطر 4)
- `contextlib` (السطر 5)
- `importlib.metadata` (السطر 6)
- `typing` (السطر 7)
- `fastapi` (السطر 9)
- `pydantic` (السطر 10)
- `apps.api.auth` (السطر 12)
- `apps.api.errors` (السطر 13)
- `apps.api.metrics` (السطر 14)
- `apps.api.publisher` (السطر 15)
- `apps.api.rate_limit` (السطر 16)
- `apps.api.routes` (السطر 17)
- `apps.api.routes` (السطر 18)
- `apps.api.services` (السطر 19)
- `apps.api.settings` (السطر 20)
- `packages.events.canonical` (السطر 21)
- `packages.observability` (السطر 22)
- `packages.observability.metrics` (السطر 23)
- `packages.redis` (السطر 24)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `377204d1f838569ade93009c23ba660f4e52113e9b2d981be63730641d84fd9d`.
