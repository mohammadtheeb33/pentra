# `packages/kafka/batch_consumer.py`

ملف Python: 345 سطراً. الوحدة: `packages.kafka.batch_consumer`.

وصف المصدر الأصلي:

> Batch consumer: each poll is processed as one unit and committed after it.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `BatchHandler` | ClassDef | 32 | `__call__:51` |
| `KafkaBatchConsumer` | ClassDef | 56 | `__init__:77`, `from_settings:107`, `group_id:149`, `running:154`, `connected:159`, `lag:164`, `is_caught_up:168`, `request_stop:178`, `stop:182`, `run:187`, `_connect:256`, `_refresh_caught_up:287`, `_refresh_lag:301`, `_commit:318` |
| `_assigned` | FunctionDef | 333 | — |
| `_partition_key` | FunctionDef | 339 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/clients.py`
- `packages/kafka/consumer.py`
- `packages/kafka/errors.py`
- `packages/kafka/rebalance.py`
- `packages/kafka/retry.py`
- `packages/kafka/topics.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `contextlib` (السطر 4)
- `logging` (السطر 5)
- `time` (السطر 6)
- `collections.abc` (السطر 7)
- `typing` (السطر 8)
- `aiokafka` (السطر 10)
- `aiokafka.errors` (السطر 11)
- `packages.config` (السطر 13)
- `packages.kafka.clients` (السطر 14)
- `packages.kafka.consumer` (السطر 15)
- `packages.kafka.errors` (السطر 16)
- `packages.kafka.rebalance` (السطر 17)
- `packages.kafka.retry` (السطر 18)
- `packages.kafka.topics` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `71fcd9f2841c2ca395f1033b7f169e785a27296745bcfcebf7b4837bdfd837d6`.
