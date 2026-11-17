# `tests/integration/kafka/test_caught_up.py`

ملف Python: 65 سطراً. الوحدة: `tests.integration.kafka.test_caught_up`.

وصف المصدر الأصلي:

> ADIS-P2-003 against a real broker: a partition with unread records is not caught up.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_a_backlogged_partition_is_caught_up_only_after_its_last_record` | AsyncFunctionDef | 18 | `handler:50` |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/events/__init__.py`
- `packages/kafka/__init__.py`
- `tests/integration/kafka/helpers.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `collections.abc` (السطر 4)
- `pytest` (السطر 6)
- `packages.config` (السطر 8)
- `packages.events` (السطر 9)
- `packages.kafka` (السطر 10)
- `tests.integration.kafka.helpers` (السطر 11)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `0d2cdea669a2d8a4194dc1c4427e01e49df083e7936781ca2a51cd2f3e46288f`.
