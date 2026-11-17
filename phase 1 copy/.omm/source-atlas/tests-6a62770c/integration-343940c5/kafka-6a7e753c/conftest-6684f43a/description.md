# `tests/integration/kafka/conftest.py`

ملف Python: 51 سطراً. الوحدة: `tests.integration.kafka.conftest`.

وصف المصدر الأصلي:

> Integration fixtures backed by a real Kafka broker.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `kafka_settings` | FunctionDef | 22 | — |
| `topics` | AsyncFunctionDef | 36 | — |
| `producer` | AsyncFunctionDef | 42 | — |
| `unique_group` | FunctionDef | 49 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/__init__.py`
- `tests/services.py`

## الواردات المصرح بها

- `collections.abc` (السطر 8)
- `pathlib` (السطر 9)
- `uuid` (السطر 10)
- `pytest` (السطر 12)
- `packages.config` (السطر 14)
- `packages.kafka` (السطر 15)
- `tests.services` (السطر 16)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `66616d7524f8e5b08fcaf7173d1fb948832a1edea4b3554e510306aa838f6261`.
