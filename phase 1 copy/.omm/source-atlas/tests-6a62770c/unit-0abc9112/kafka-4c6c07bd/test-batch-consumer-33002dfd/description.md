# `tests/unit/kafka/test_batch_consumer.py`

ملف Python: 335 سطراً. الوحدة: `tests.unit.kafka.test_batch_consumer`.

وصف المصدر الأصلي:

> Batch consumer: one handler call per poll, commits only after the handler succeeded.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_record` | FunctionDef | 22 | — |
| `Handler` | ClassDef | 26 | `__init__:29`, `__call__:34` |
| `_consumer` | FunctionDef | 40 | — |
| `test_each_poll_is_one_batch_committed_after_the_handler` | AsyncFunctionDef | 50 | — |
| `test_empty_polls_do_not_reach_the_handler` | AsyncFunctionDef | 69 | — |
| `test_an_aborted_batch_is_not_committed_and_consumption_stops` | AsyncFunctionDef | 78 | — |
| `test_a_failing_handler_ends_the_run_without_committing` | AsyncFunctionDef | 93 | — |
| `test_commits_refused_by_a_rebalance_are_not_fatal` | AsyncFunctionDef | 105 | — |
| `test_cannot_run_twice_concurrently` | AsyncFunctionDef | 120 | `blocking:124` |
| `test_invalid_configuration_is_rejected` | FunctionDef | 145 | — |
| `test_joining_is_retried_while_the_broker_is_down` | AsyncFunctionDef | 161 | `factory:170` |
| `test_stopping_while_waiting_for_the_broker` | AsyncFunctionDef | 188 | — |
| `test_non_transient_start_errors_are_raised` | AsyncFunctionDef | 207 | — |
| `test_lag_is_reported_per_partition` | AsyncFunctionDef | 220 | — |
| `test_a_stop_requested_before_run_is_honoured` | AsyncFunctionDef | 232 | — |
| `PositionsHandler` | ClassDef | 244 | `__init__:247`, `__call__:251` |
| `test_returned_positions_are_committed_instead_of_the_batch_end` | AsyncFunctionDef | 258 | — |
| `test_positions_of_partitions_no_longer_assigned_are_not_committed` | AsyncFunctionDef | 270 | — |
| `test_empty_positions_commit_nothing` | AsyncFunctionDef | 279 | — |
| `test_idle_calls_reach_the_handler_with_no_records` | AsyncFunctionDef | 287 | — |
| `test_idle_consumers_know_which_partitions_are_caught_up` | AsyncFunctionDef | 304 | `handler:322` |

## الاعتماديات المحلية المباشرة

- `packages/kafka/__init__.py`
- `tests/unit/kafka/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `collections.abc` (السطر 4)
- `pytest` (السطر 6)
- `aiokafka.errors` (السطر 7)
- `packages.kafka` (السطر 9)
- `tests.unit.kafka.fakes` (السطر 16)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `fb4693dc8ee2e2c93a33522805ca7dbfcd06c5623d5b193e0a321de83c92ddf1`.
