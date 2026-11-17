# `tests/integration/api/conftest.py`

ملف Python: 46 سطراً. الوحدة: `tests.integration.api.conftest`.

وصف المصدر الأصلي:

> The ingestion API wired to a real, disposable Kafka broker.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `api_settings` | FunctionDef | 23 | — |
| `api` | AsyncFunctionDef | 36 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/app.py`
- `apps/api/settings.py`
- `packages/config/__init__.py`
- `packages/kafka/__init__.py`
- `tests/integration/api/helpers.py`
- `tests/services.py`

## الواردات المصرح بها

- `collections.abc` (السطر 6)
- `pathlib` (السطر 7)
- `httpx2` (السطر 9)
- `pytest` (السطر 10)
- `apps.api.app` (السطر 12)
- `apps.api.settings` (السطر 13)
- `packages.config` (السطر 14)
- `packages.kafka` (السطر 15)
- `tests.integration.api.helpers` (السطر 16)
- `tests.services` (السطر 17)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `29e363f4a744cc4de164d4749172506f77969c0169ddf82550f9df1695ff7e50`.
