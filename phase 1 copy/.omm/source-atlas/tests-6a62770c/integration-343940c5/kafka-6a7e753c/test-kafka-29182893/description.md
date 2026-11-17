# `tests/integration/kafka/test_kafka.py`

ملف Python: 193 سطراً. الوحدة: `tests.integration.kafka.test_kafka`.

وصف المصدر الأصلي:

> Producer, consumer, dead-lettering and topic provisioning against a real broker.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_envelope` | FunctionDef | 34 | — |
| `Collector` | ClassDef | 43 | `__init__:46`, `__call__:53` |
| `_consumer` | FunctionDef | 63 | — |
| `test_every_topic_exists_and_provisioning_is_idempotent` | AsyncFunctionDef | 72 | — |
| `test_published_event_is_consumed_and_committed` | AsyncFunctionDef | 86 | — |
| `test_poison_record_is_dead_lettered` | AsyncFunctionDef | 121 | — |
| `test_failing_handler_is_dead_lettered_after_retries` | AsyncFunctionDef | 148 | — |
| `_committed_offset` | AsyncFunctionDef | 178 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/events/__init__.py`
- `packages/kafka/__init__.py`
- `packages/observability/__init__.py`
- `tests/integration/kafka/helpers.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `uuid` (السطر 4)
- `pytest` (السطر 6)
- `aiokafka` (السطر 7)
- `aiokafka.admin` (السطر 8)
- `aiokafka.structs` (السطر 9)
- `packages.config` (السطر 11)
- `packages.events` (السطر 12)
- `packages.kafka` (السطر 13)
- `packages.observability` (السطر 23)
- `tests.integration.kafka.helpers` (السطر 24)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `a44838e82b26acf8fa5f8bd0d0313b2fa3aa512e6d196e5f63faa2ff92a29c60`.
