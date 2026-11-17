# `packages/kafka/producer.py`

ملف Python: 279 سطراً. الوحدة: `packages.kafka.producer`.

وصف المصدر الأصلي:

> Event producer.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `RecordMetadataLike` | ClassDef | 24 | `partition:28`, `offset:33` |
| `MetadataClient` | ClassDef | 38 | `fetch_all_metadata:41` |
| `ProducerClient` | ClassDef | 46 | `client:50`, `start:54`, `stop:58`, `partitions_for:62`, `send_and_wait:66` |
| `PublishedRecord` | ClassDef | 80 | — |
| `KafkaProducer` | ClassDef | 88 | `__init__:100`, `from_settings:115`, `started:127`, `start:131`, `stop:146`, `partitions_for:154`, `ping:168`, `publish:180`, `send_raw:221`, `__aenter__:269`, `__aexit__:273` |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/events/__init__.py`
- `packages/kafka/clients.py`
- `packages/kafka/errors.py`
- `packages/kafka/retry.py`
- `packages/kafka/serialization.py`
- `packages/kafka/topics.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `contextlib` (السطر 4)
- `logging` (السطر 5)
- `collections.abc` (السطر 6)
- `dataclasses` (السطر 7)
- `types` (السطر 8)
- `typing` (السطر 9)
- `aiokafka` (السطر 11)
- `packages.config` (السطر 13)
- `packages.events` (السطر 14)
- `packages.kafka.clients` (السطر 15)
- `packages.kafka.errors` (السطر 16)
- `packages.kafka.retry` (السطر 17)
- `packages.kafka.serialization` (السطر 18)
- `packages.kafka.topics` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `373ae2aa3f6ed11d056d8d87c604458993c4198767750c7820d9b19f31b30dd6`.
