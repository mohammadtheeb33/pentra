# `apps/api/routes/events.py`

ملف Python: 311 سطراً. الوحدة: `apps.api.routes.events`.

وصف المصدر الأصلي:

> Event ingestion endpoints.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_documented` | FunctionDef | 44 | — |
| `_json_body` | FunctionDef | 59 | — |
| `ingest_event` | AsyncFunctionDef | 81 | — |
| `ingest_batch` | AsyncFunctionDef | 130 | — |
| `_as_mapping` | FunctionDef | 187 | — |
| `_batch_items` | FunctionDef | 193 | — |
| `_received_now` | FunctionDef | 208 | — |
| `_rejection` | FunctionDef | 217 | — |
| `_publish` | AsyncFunctionDef | 226 | — |
| `_binding_mismatch` | FunctionDef | 263 | — |
| `_log_accepted` | FunctionDef | 283 | — |
| `_log_ingested` | FunctionDef | 301 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/auth.py`
- `apps/api/dependencies.py`
- `apps/api/errors.py`
- `apps/api/publisher.py`
- `apps/api/schemas.py`
- `apps/api/services.py`
- `packages/events/canonical/__init__.py`
- `packages/events/canonical/v1.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `logging` (السطر 8)
- `math` (السطر 9)
- `time` (السطر 10)
- `collections.abc` (السطر 11)
- `datetime` (السطر 12)
- `typing` (السطر 13)
- `uuid` (السطر 14)
- `fastapi` (السطر 16)
- `apps.api.auth` (السطر 18)
- `apps.api.dependencies` (السطر 19)
- `apps.api.errors` (السطر 20)
- `apps.api.publisher` (السطر 21)
- `apps.api.schemas` (السطر 22)
- `apps.api.services` (السطر 23)
- `packages.events.canonical` (السطر 24)
- `packages.events.canonical.v1` (السطر 30)
- `packages.observability` (السطر 31)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `1fdf7dc820903eb26baeff0ecb3df90b336f474da701707480168dbfa10831b3`.
