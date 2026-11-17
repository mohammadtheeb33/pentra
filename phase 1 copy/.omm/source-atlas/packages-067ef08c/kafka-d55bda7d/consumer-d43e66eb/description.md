# `packages/kafka/consumer.py`

ملف Python: 437 سطراً. الوحدة: `packages.kafka.consumer`.

وصف المصدر الأصلي:

> Event consumer with retries, dead-lettering and graceful shutdown.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `ConsumerRecordLike` | ClassDef | 33 | `topic:37`, `partition:42`, `offset:47`, `timestamp:52`, `key:57`, `value:62`, `headers:67` |
| `ConsumerClient` | ClassDef | 72 | `start:75`, `stop:79`, `getmany:83`, `commit:89`, `assignment:93`, `highwater:97`, `position:101` |
| `MessageContext` | ClassDef | 107 | `from_record:118` |
| `MessageHandler` | ClassDef | 130 | `__call__:140` |
| `KafkaConsumer` | ClassDef | 145 | `__init__:167`, `from_settings:197`, `group_id:237`, `running:242`, `request_stop:246`, `stop:250`, `run:255`, `_process_batches:292`, `_commit:314`, `_process:328`, `_handle:341`, `_dead_letter_record:397` |
| `_StopDuringOutage` | ClassDef | 417 | — |
| `validate_subscription` | FunctionDef | 421 | — |
| `_is_retriable_handler_error` | FunctionDef | 436 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/events/__init__.py`
- `packages/kafka/clients.py`
- `packages/kafka/dead_letter.py`
- `packages/kafka/errors.py`
- `packages/kafka/rebalance.py`
- `packages/kafka/retry.py`
- `packages/kafka/serialization.py`
- `packages/kafka/topics.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `logging` (السطر 4)
- `re` (السطر 5)
- `collections.abc` (السطر 6)
- `dataclasses` (السطر 7)
- `typing` (السطر 8)
- `aiokafka` (السطر 10)
- `aiokafka.errors` (السطر 11)
- `packages.config` (السطر 13)
- `packages.events` (السطر 14)
- `packages.kafka.clients` (السطر 15)
- `packages.kafka.dead_letter` (السطر 20)
- `packages.kafka.errors` (السطر 21)
- `packages.kafka.rebalance` (السطر 22)
- `packages.kafka.retry` (السطر 23)
- `packages.kafka.serialization` (السطر 24)
- `packages.kafka.topics` (السطر 25)
- `packages.observability` (السطر 26)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `6f5e2b02b6c20adb2b97f88a21d96b7e18488bc647fcd67d09589a56557bc624`.
