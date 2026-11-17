# `tests/integration/kafka/helpers.py`

ملف Python: 142 سطراً. الوحدة: `tests.integration.kafka.helpers`.

وصف المصدر الأصلي:

> Helpers shared by the Kafka integration tests.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `end_offsets` | AsyncFunctionDef | 25 | — |
| `commit_group_offsets` | AsyncFunctionDef | 49 | — |
| `committed_offsets` | AsyncFunctionDef | 64 | — |
| `read_from` | AsyncFunctionDef | 80 | — |
| `read_until` | AsyncFunctionDef | 113 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/__init__.py`
- `packages/kafka/consumer.py`

## الواردات المصرح بها

- `asyncio` (السطر 9)
- `collections.abc` (السطر 10)
- `typing` (السطر 11)
- `uuid` (السطر 12)
- `aiokafka` (السطر 14)
- `packages.config` (السطر 16)
- `packages.kafka` (السطر 17)
- `packages.kafka.consumer` (السطر 18)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `6f20c69e64b92e9ec132dc9951a83fbd9497a7b72db55e98f130c0fcd19b1969`.
