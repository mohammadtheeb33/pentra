# `tests/integration/api/test_ingestion.py`

ملف Python: 73 سطراً. الوحدة: `tests.integration.api.test_ingestion`.

وصف المصدر الأصلي:

> HTTP ingestion lands in Kafka with its envelope, provenance and trace intact.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_ready_when_kafka_is_reachable` | AsyncFunctionDef | 21 | — |
| `test_accepted_event_is_in_kafka_with_provenance` | AsyncFunctionDef | 27 | — |
| `test_batch_events_reach_their_topics` | AsyncFunctionDef | 54 | — |

## الاعتماديات المحلية المباشرة

- `apps/api/settings.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `tests/integration/api/helpers.py`
- `tests/integration/kafka/helpers.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `datetime` (السطر 3)
- `uuid` (السطر 4)
- `httpx2` (السطر 6)
- `pytest` (السطر 7)
- `apps.api.settings` (السطر 9)
- `packages.events.canonical` (السطر 10)
- `packages.kafka` (السطر 11)
- `tests.integration.api.helpers` (السطر 12)
- `tests.integration.kafka.helpers` (السطر 13)
- `tests.unit.events.canonical.samples` (السطر 14)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `c944b9564bb97ec00e914a0f4c0ab79465456563fe886832ea955ed9f1fd0e04`.
