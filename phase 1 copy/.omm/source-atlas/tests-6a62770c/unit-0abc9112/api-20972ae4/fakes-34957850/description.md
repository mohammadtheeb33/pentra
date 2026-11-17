# `tests/unit/api/fakes.py`

ملف Python: 74 سطراً. الوحدة: `tests.unit.api.fakes`.

وصف المصدر الأصلي:

> Test doubles and builders for the ingestion API.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `api_settings` | FunctionDef | 20 | — |
| `RecordingPublisher` | ClassDef | 34 | `start:43`, `stop:46`, `ready:49`, `publish:52`, `events:58` |
| `api_client` | FunctionDef | 64 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/app.py`
- `apps/api/publisher.py`
- `apps/api/rate_limit.py`
- `apps/api/settings.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `contextlib` (السطر 4)
- `dataclasses` (السطر 5)
- `fastapi.testclient` (السطر 7)
- `apps.api.app` (السطر 9)
- `apps.api.publisher` (السطر 10)
- `apps.api.rate_limit` (السطر 11)
- `apps.api.settings` (السطر 12)
- `packages.events.canonical` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `3a2b01e67e7d272235a231f288579206f0e9904dc47c56ba2121cfe4f75a5d5e`.
