# `tests/unit/kafka/test_producer.py`

ملف Python: 138 سطراً. الوحدة: `tests.unit.kafka.test_producer`.

وصف المصدر الأصلي:

> KafkaProducer behavior over an in-memory client.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_publish_sends_serialized_envelope_with_key_and_headers` | AsyncFunctionDef | 10 | — |
| `test_transient_failures_are_retried` | AsyncFunctionDef | 29 | — |
| `test_publish_error_after_exhausting_retries` | AsyncFunctionDef | 40 | — |
| `test_permanent_failures_are_not_retried` | AsyncFunctionDef | 53 | — |
| `test_publishing_to_the_dead_letter_topic_directly_is_rejected` | AsyncFunctionDef | 65 | — |
| `test_publish_before_start_is_rejected` | AsyncFunctionDef | 71 | — |
| `test_start_and_stop_are_idempotent` | AsyncFunctionDef | 78 | — |
| `test_context_manager_stops_on_error` | AsyncFunctionDef | 92 | — |
| `test_extra_headers_follow_the_envelope_headers` | AsyncFunctionDef | 102 | — |
| `test_partitions_for_reports_topic_partitions` | AsyncFunctionDef | 115 | — |
| `test_partitions_for_requires_a_started_producer` | AsyncFunctionDef | 120 | — |
| `test_ping_asks_a_broker_every_time` | AsyncFunctionDef | 125 | — |
| `test_ping_requires_a_started_producer` | AsyncFunctionDef | 136 | — |

## الاعتماديات المحلية المباشرة

- `packages/kafka/__init__.py`
- `tests/unit/kafka/fakes.py`

## الواردات المصرح بها

- `pytest` (السطر 3)
- `aiokafka.errors` (السطر 4)
- `packages.kafka` (السطر 6)
- `tests.unit.kafka.fakes` (السطر 7)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `1e0fa1be5e18a0a16a5dfd8047afc92806e0b8d4557295ef0b6aa16d47754806`.
