# `tests/unit/kafka/test_admin.py`

ملف Python: 77 سطراً. الوحدة: `tests.unit.kafka.test_admin`.

وصف المصدر الأصلي:

> Idempotent topic provisioning over an in-memory admin client.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Response` | ClassDef | 15 | — |
| `FakeAdminClient` | ClassDef | 22 | `start:30`, `close:33`, `list_topics:36`, `create_topics:39` |
| `test_creates_missing_topics_only_once` | AsyncFunctionDef | 53 | — |
| `test_topic_created_concurrently_is_not_an_error` | AsyncFunctionDef | 65 | — |
| `test_broker_rejection_raises` | AsyncFunctionDef | 71 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/kafka/__init__.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `dataclasses` (السطر 4)
- `pytest` (السطر 6)
- `aiokafka.admin` (السطر 7)
- `aiokafka.errors` (السطر 8)
- `packages.config` (السطر 10)
- `packages.kafka` (السطر 11)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `f56f846bb4f37762b957163fde14a5c483ceb862794f597c3eae9360cbb78ef0`.
