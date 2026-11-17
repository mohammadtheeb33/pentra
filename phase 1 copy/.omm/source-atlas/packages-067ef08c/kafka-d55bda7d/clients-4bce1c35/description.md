# `packages/kafka/clients.py`

ملف Python: 104 سطراً. الوحدة: `packages.kafka.clients`.

وصف المصدر الأصلي:

> aiokafka client options derived from settings.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `security_options` | FunctionDef | 18 | — |
| `producer_options` | FunctionDef | 56 | — |
| `consumer_options` | FunctionDef | 66 | — |
| `is_retriable_kafka_error` | FunctionDef | 83 | — |
| `is_transient_transport_error` | FunctionDef | 94 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/errors.py`

## الواردات المصرح بها

- `typing` (السطر 7)
- `aiokafka.errors` (السطر 9)
- `aiokafka.helpers` (السطر 10)
- `packages.config` (السطر 12)
- `packages.kafka.errors` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `92ba0fea801b75631ffc9f9fdf93cfa99aaaf45ec9cbd1209c2b52f6da040135`.
