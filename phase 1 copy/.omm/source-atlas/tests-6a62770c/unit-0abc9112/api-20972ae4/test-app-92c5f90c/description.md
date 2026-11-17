# `tests/unit/api/test_app.py`

ملف Python: 97 سطراً. الوحدة: `tests.unit.api.test_app`.

وصف المصدر الأصلي:

> Application factory, lifecycle, probes and the process entry point.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_publisher_follows_the_application_lifecycle` | FunctionDef | 16 | — |
| `test_default_components_are_kafka_and_token_bucket` | FunctionDef | 26 | — |
| `test_health_is_unauthenticated_and_correlated` | FunctionDef | 35 | — |
| `test_readiness_reflects_the_publisher` | FunctionDef | 52 | — |
| `test_probes_ignore_credentials` | FunctionDef | 61 | — |
| `test_entrypoint_fails_fast_without_configuration` | FunctionDef | 67 | — |
| `test_entrypoint_serves_with_structured_logging_only` | FunctionDef | 76 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/__init__.py`
- `apps/api/__main__.py`
- `apps/api/app.py`
- `apps/api/publisher.py`
- `apps/api/rate_limit.py`
- `apps/api/services.py`
- `tests/unit/api/fakes.py`

## الواردات المصرح بها

- `pathlib` (السطر 3)
- `pytest` (السطر 5)
- `uvicorn` (السطر 6)
- `apps.api` (السطر 8)
- `apps.api.app` (السطر 9)
- `apps.api.publisher` (السطر 10)
- `apps.api.rate_limit` (السطر 11)
- `apps.api.services` (السطر 12)
- `tests.unit.api.fakes` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `ebe3318eef499f9b91e8eb389347b34d96b733e799dc6d830b2d9819e49f228c`.
