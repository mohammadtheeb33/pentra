# `apps/api/publisher.py`

ملف Python: 193 سطراً. الوحدة: `apps.api.publisher`.

وصف المصدر الأصلي:

> Hand-off of accepted events to Kafka.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `IngestContext` | ClassDef | 42 | — |
| `PublishUnavailableError` | ClassDef | 50 | — |
| `EventPublisher` | ClassDef | 54 | `start:57`, `stop:61`, `ready:65`, `publish:69` |
| `KafkaEventPublisher` | ClassDef | 74 | `__init__:86`, `from_settings:101`, `start:110`, `_connect_in_background:121`, `stop:141`, `ready:148`, `publish:163`, `_publish_one:185` |

## الاعتماديات المحلية المباشرة

- `apps/api/settings.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `logging` (السطر 4)
- `collections.abc` (السطر 5)
- `dataclasses` (السطر 6)
- `typing` (السطر 7)
- `aiokafka.errors` (السطر 9)
- `apps.api.settings` (السطر 11)
- `packages.events.canonical` (السطر 12)
- `packages.kafka` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `18593860df03aa97da9c4a722ad28cfe9767f8b6d1e2066259f59a1bcb07b242`.
