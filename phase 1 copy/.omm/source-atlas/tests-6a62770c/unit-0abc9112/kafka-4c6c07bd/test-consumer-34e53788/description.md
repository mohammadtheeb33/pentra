# `tests/unit/kafka/test_consumer.py`

ملف Python: 378 سطراً. الوحدة: `tests.unit.kafka.test_consumer`.

وصف المصدر الأصلي:

> KafkaConsumer processing, retries, dead-lettering, commits and shutdown.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Handler` | ClassDef | 36 | `__init__:39`, `__call__:43` |
| `Harness` | ClassDef | 50 | `__init__:53`, `run:74`, `dead_letters:78` |
| `_record` | FunctionDef | 85 | — |
| `test_valid_records_are_handled_in_order_and_committed` | AsyncFunctionDef | 89 | — |
| `test_poison_record_is_dead_lettered_without_calling_the_handler` | AsyncFunctionDef | 111 | — |
| `test_transient_handler_failures_are_retried` | AsyncFunctionDef | 128 | — |
| `test_record_is_dead_lettered_after_retries_are_exhausted` | AsyncFunctionDef | 140 | — |
| `test_non_retriable_failure_is_dead_lettered_immediately` | AsyncFunctionDef | 155 | — |
| `test_nothing_is_committed_when_dead_lettering_fails` | AsyncFunctionDef | 167 | — |
| `test_stop_request_leaves_remaining_records_uncommitted` | AsyncFunctionDef | 178 | — |
| `test_stop_waits_for_run_to_return` | AsyncFunctionDef | 199 | — |
| `test_running_twice_concurrently_is_rejected` | AsyncFunctionDef | 214 | — |
| `test_invalid_configuration_is_rejected` | FunctionDef | 235 | — |
| `test_handler_runs_inside_the_event_trace_context` | AsyncFunctionDef | 250 | — |
| `test_retries_and_dead_letters_are_logged_with_the_event_trace` | AsyncFunctionDef | 272 | — |
| `test_poison_record_is_correlated_through_its_trace_header` | AsyncFunctionDef | 288 | — |
| `test_outages_are_retried_until_they_recover_never_dead_lettered` | AsyncFunctionDef | 308 | — |
| `test_a_stop_during_an_outage_leaves_the_record_uncommitted` | AsyncFunctionDef | 320 | — |
| `test_settled_records_are_committed_when_a_later_one_cannot_be_dead_lettered` | AsyncFunctionDef | 336 | — |
| `test_rebalance_refused_commits_are_not_fatal` | AsyncFunctionDef | 348 | `refuse:351` |
| `test_a_stop_requested_before_run_is_honoured` | AsyncFunctionDef | 362 | — |
| `_second_run` | AsyncFunctionDef | 374 | — |

## الاعتماديات المحلية المباشرة

- `packages/events/__init__.py`
- `packages/kafka/__init__.py`
- `packages/observability/__init__.py`
- `tests/unit/kafka/fakes.py`
- `tests/unit/log_capture.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `logging` (السطر 4)
- `pytest` (السطر 6)
- `aiokafka.errors` (السطر 7)
- `packages.events` (السطر 9)
- `packages.kafka` (السطر 10)
- `packages.observability` (السطر 20)
- `tests.unit.kafka.fakes` (السطر 21)
- `tests.unit.log_capture` (السطر 31)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `794ec296790d5850762cef138fd0c72109cf0286b41f5c463639f71f9b529cee`.
