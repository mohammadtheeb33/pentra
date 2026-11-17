# `tests/unit/normalizer/test_components.py`

ملف Python: 127 سطراً. الوحدة: `tests.unit.normalizer.test_components`.

وصف المصدر الأصلي:

> Output publisher and failure classification.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_normalized` | FunctionDef | 20 | — |
| `test_normalized_events_go_to_the_security_events_topic` | AsyncFunctionDef | 31 | — |
| `test_nothing_to_publish_sends_nothing` | AsyncFunctionDef | 51 | — |
| `test_publishing_is_bounded_in_time` | AsyncFunctionDef | 61 | — |
| `_DriverError` | ClassDef | 76 | `__init__:77` |
| `test_outages_are_transient` | FunctionDef | 101 | — |
| `test_data_errors_and_bugs_are_not_transient` | FunctionDef | 117 | — |
| `test_persistence_errors_never_quote_the_database_message` | FunctionDef | 121 | — |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/errors.py`
- `apps/normalizer/normalization.py`
- `apps/normalizer/publisher.py`
- `packages/kafka/__init__.py`
- `tests/unit/events/canonical/samples.py`
- `tests/unit/kafka/fakes.py`
- `tests/unit/normalizer/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `json` (السطر 4)
- `pytest` (السطر 6)
- `aiokafka.errors` (السطر 7)
- `sqlalchemy.exc` (السطر 8)
- `sqlalchemy.exc` (السطر 9)
- `apps.normalizer.errors` (السطر 11)
- `apps.normalizer.normalization` (السطر 12)
- `apps.normalizer.publisher` (السطر 13)
- `packages.kafka` (السطر 14)
- `tests.unit.events.canonical.samples` (السطر 15)
- `tests.unit.kafka.fakes` (السطر 16)
- `tests.unit.normalizer.fakes` (السطر 17)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `d985c60baa9d5facd8f511517020b908d3f44aff8207b5929abfb0dbeabc909e`.
