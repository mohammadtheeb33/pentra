# `apps/api/schemas.py`

ملف Python: 48 سطراً. الوحدة: `apps.api.schemas`.

وصف المصدر الأصلي:

> Response models of the ingestion API (request bodies are canonical events).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `HealthResponse` | ClassDef | 11 | — |
| `ReadinessResponse` | ClassDef | 17 | — |
| `EventAccepted` | ClassDef | 24 | — |
| `AcceptedEvent` | ClassDef | 32 | — |
| `BatchAccepted` | ClassDef | 39 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/errors.py`

## الواردات المصرح بها

- `typing` (السطر 3)
- `uuid` (السطر 4)
- `pydantic` (السطر 6)
- `apps.api.errors` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `4ddfd96e81a334d48ade7d17634698f0664c0a8417f87e557b5667cd0117071e`.
