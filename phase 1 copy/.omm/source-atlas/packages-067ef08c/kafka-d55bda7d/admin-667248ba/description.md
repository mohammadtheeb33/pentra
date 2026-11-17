# `packages/kafka/admin.py`

ملف Python: 114 سطراً. الوحدة: `packages.kafka.admin`.

وصف المصدر الأصلي:

> Idempotent topic provisioning.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `CreateTopicsResponse` | ClassDef | 20 | `topic_errors:24` |
| `AdminClient` | ClassDef | 29 | `start:32`, `close:36`, `list_topics:40`, `create_topics:44` |
| `ensure_topics` | AsyncFunctionDef | 51 | — |
| `_admin_client_factory` | FunctionDef | 87 | `create_client:88` |
| `_new_topic` | FunctionDef | 97 | — |
| `_raise_for_topic_errors` | FunctionDef | 106 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/clients.py`
- `packages/kafka/errors.py`
- `packages/kafka/topics.py`

## الواردات المصرح بها

- `logging` (السطر 3)
- `collections.abc` (السطر 4)
- `typing` (السطر 5)
- `aiokafka.admin` (السطر 7)
- `aiokafka.errors` (السطر 8)
- `packages.config` (السطر 10)
- `packages.kafka.clients` (السطر 11)
- `packages.kafka.errors` (السطر 12)
- `packages.kafka.topics` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `a1847122f44aa2deb6d1b1a1c514ed84fcba66de7dac5d0a438136358a9a418b`.
