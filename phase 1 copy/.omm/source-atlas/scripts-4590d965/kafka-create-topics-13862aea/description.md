# `scripts/kafka_create_topics.py`

ملف Python: 48 سطراً. الوحدة: `scripts.kafka_create_topics`.

وصف المصدر الأصلي:

> Create the ADIS Kafka topics that do not exist yet. Safe to run repeatedly.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `main` | AsyncFunctionDef | 20 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 8)
- `logging` (السطر 9)
- `sys` (السطر 10)
- `aiokafka.errors` (السطر 12)
- `packages.config` (السطر 14)
- `packages.kafka` (السطر 15)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `2193afec11f4980e211cfc5eb003563f258ed3c30b1926dccfce8d65c398a828`.
