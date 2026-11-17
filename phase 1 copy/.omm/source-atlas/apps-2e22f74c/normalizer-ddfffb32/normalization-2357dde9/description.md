# `apps/normalizer/normalization.py`

ملف Python: 438 سطراً. الوحدة: `apps.normalizer.normalization`.

وصف المصدر الأصلي:

> Normalization of accepted telemetry into canonical events.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Provenance` | ClassDef | 101 | `of:113`, `forwarded_headers:125` |
| `NormalizedEvent` | ClassDef | 138 | — |
| `normalize_record` | FunctionDef | 158 | — |
| `_future_skew` | FunctionDef | 205 | — |
| `normalize_document` | FunctionDef | 212 | — |
| `normalize_timestamp` | FunctionDef | 231 | — |
| `normalize_address` | FunctionDef | 254 | — |
| `normalize_port` | FunctionDef | 272 | — |
| `normalize_protocol` | FunctionDef | 284 | — |
| `ingestion_metadata` | FunctionDef | 296 | — |
| `with_ingestion_metadata` | FunctionDef | 324 | — |
| `without_ingestion_metadata` | FunctionDef | 336 | — |
| `_validate` | FunctionDef | 345 | — |
| `_fill_from_envelope` | FunctionDef | 349 | — |
| `_rewrite` | FunctionDef | 370 | — |
| `_from_epoch` | FunctionDef | 385 | — |
| `_rfc2822` | FunctionDef | 397 | — |
| `_iso` | FunctionDef | 405 | — |
| `_latest_schema_version` | FunctionDef | 409 | — |
| `_header` | FunctionDef | 418 | — |
| `_host_scope` | FunctionDef | 431 | — |
| `_is_client_id` | FunctionDef | 437 | — |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/errors.py`
- `packages/events/__init__.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `contextlib` (السطر 31)
- `email.utils` (السطر 32)
- `re` (السطر 33)
- `collections.abc` (السطر 34)
- `dataclasses` (السطر 35)
- `datetime` (السطر 36)
- `decimal` (السطر 37)
- `functools` (السطر 38)
- `ipaddress` (السطر 39)
- `typing` (السطر 40)
- `pydantic` (السطر 42)
- `apps.normalizer.errors` (السطر 44)
- `packages.events` (السطر 45)
- `packages.events.canonical` (السطر 46)
- `packages.kafka` (السطر 53)
- `packages.observability` (السطر 61)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `3ca7a067fe515bf7841ea7758511ca17e83d4179bb46ff5edc2ee311e15738cd`.
