# `apps/api/auth.py`

ملف Python: 88 سطراً. الوحدة: `apps.api.auth`.

وصف المصدر الأصلي:

> Ingestion client authentication: bearer tokens from ``API_INGEST_TOKENS``.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `IngestClient` | ClassDef | 28 | `bound_agent_id:45`, `host_scope:50` |
| `TokenAuthenticator` | ClassDef | 62 | `__init__:65`, `authenticate:79` |
| `_digest` | FunctionDef | 87 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/__init__.py`

## الواردات المصرح بها

- `hashlib` (السطر 8)
- `collections.abc` (السطر 9)
- `dataclasses` (السطر 10)
- `uuid` (السطر 11)
- `fastapi.security` (السطر 13)
- `packages.config` (السطر 15)
- `packages.kafka` (السطر 16)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `10d71cf3b382b0a0f42905fa35d01d8550487e2e20b087c8ee693c2d02e08aea`.
