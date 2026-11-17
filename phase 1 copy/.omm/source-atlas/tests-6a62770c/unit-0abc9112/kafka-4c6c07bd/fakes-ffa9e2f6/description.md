# `tests/unit/kafka/fakes.py`

ملف Python: 173 سطراً. الوحدة: `tests.unit.kafka.fakes`.

وصف المصدر الأصلي:

> In-memory stand-ins for aiokafka clients, used by the Kafka unit tests.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `make_envelope` | FunctionDef | 13 | — |
| `upper_jitter` | FunctionDef | 25 | — |
| `RecordingSleep` | ClassDef | 30 | `__init__:33`, `__call__:36` |
| `RecordMetadata` | ClassDef | 41 | — |
| `SentRecord` | ClassDef | 50 | — |
| `FakeMetadataClient` | ClassDef | 59 | `__init__:62`, `fetch_all_metadata:66` |
| `FakeProducerClient` | ClassDef | 73 | `__init__:80`, `start:87`, `stop:90`, `partitions_for:93`, `send_and_wait:96` |
| `fake_producer` | FunctionDef | 111 | — |
| `ConsumerRecord` | ClassDef | 122 | — |
| `FakeConsumerClient` | ClassDef | 135 | `start:147`, `stop:150`, `getmany:153`, `commit:163`, `assignment:166`, `highwater:169`, `position:172` |

## الاعتماديات المحلية المباشرة

- `packages/events/__init__.py`
- `packages/kafka/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `collections.abc` (السطر 4)
- `dataclasses` (السطر 5)
- `packages.events` (السطر 7)
- `packages.kafka` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `d59e506b397515b6e7373cc2b6a3f152a19ce3be3fd6f3fdb3ae17504f1f7b28`.
