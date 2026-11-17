# `apps/normalizer/service.py`

ملف Python: 227 سطراً. الوحدة: `apps.normalizer.service`.

وصف المصدر الأصلي:

> Normalizer service: wires Kafka, the database, the pipeline and the health listener.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `NormalizerService` | ClassDef | 41 | `__init__:54`, `from_settings:89`, `run:145`, `_connect_producer:184`, `_health:208`, `_ready:211`, `_metrics_page:222` |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/metrics.py`
- `apps/normalizer/pipeline.py`
- `apps/normalizer/publisher.py`
- `apps/normalizer/settings.py`
- `apps/normalizer/store.py`
- `packages/database/__init__.py`
- `packages/kafka/__init__.py`
- `packages/observability/health_server.py`
- `packages/observability/metrics.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `contextlib` (السطر 4)
- `json` (السطر 5)
- `logging` (السطر 6)
- `typing` (السطر 7)
- `aiokafka.errors` (السطر 9)
- `apps.normalizer.metrics` (السطر 11)
- `apps.normalizer.pipeline` (السطر 12)
- `apps.normalizer.publisher` (السطر 13)
- `apps.normalizer.settings` (السطر 14)
- `apps.normalizer.store` (السطر 15)
- `packages.database` (السطر 16)
- `packages.kafka` (السطر 17)
- `packages.observability.health_server` (السطر 24)
- `packages.observability.metrics` (السطر 29)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `6f2fe62b9f6aae7177b69e2220657f740d57f9e584bafb18a2685a757eebb3ab`.
