# `apps/api/services.py`

ملف Python: 32 سطراً. الوحدة: `apps.api.services`.

وصف المصدر الأصلي:

> Components shared by request handlers, injected through ``app.state``.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `ApiServices` | ClassDef | 16 | — |
| `get_services` | FunctionDef | 27 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/auth.py`
- `apps/api/metrics.py`
- `apps/api/publisher.py`
- `apps/api/rate_limit.py`
- `apps/api/settings.py`
- `packages/redis/__init__.py`

## الواردات المصرح بها

- `dataclasses` (السطر 3)
- `fastapi` (السطر 5)
- `apps.api.auth` (السطر 7)
- `apps.api.metrics` (السطر 8)
- `apps.api.publisher` (السطر 9)
- `apps.api.rate_limit` (السطر 10)
- `apps.api.settings` (السطر 11)
- `packages.redis` (السطر 12)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `48927fe3dbeafcf66ce3c02ee186e3889a3bc4c82e3fccff51b0f334fe2e0c9b`.
