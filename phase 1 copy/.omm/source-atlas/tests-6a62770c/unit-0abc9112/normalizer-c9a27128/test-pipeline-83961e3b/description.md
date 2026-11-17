# `tests/unit/normalizer/test_pipeline.py`

ملف Python: 320 سطراً. الوحدة: `tests.unit.normalizer.test_pipeline`.

وصف المصدر الأصلي:

> Pipeline: idempotent storage and publication, retries, isolation and dead-lettering.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `record_of_id` | FunctionDef | 26 | — |
| `_records` | FunctionDef | 30 | — |
| `test_valid_records_are_stored_and_published_once` | AsyncFunctionDef | 39 | — |
| `test_one_transaction_per_batch` | AsyncFunctionDef | 60 | — |
| `test_stored_and_published_events_are_identical` | AsyncFunctionDef | 69 | — |
| `test_duplicates_within_a_batch_produce_one_row_and_one_publication` | AsyncFunctionDef | 81 | — |
| `test_redelivered_batches_are_neither_stored_nor_published_again` | AsyncFunctionDef | 93 | — |
| `test_resubmitted_events_keep_the_first_stored_version` | AsyncFunctionDef | 105 | — |
| `test_duplicates_mixed_with_new_events_only_publish_the_new_ones` | AsyncFunctionDef | 121 | — |
| `test_malformed_records_are_dead_lettered_and_the_rest_processed` | AsyncFunctionDef | 138 | — |
| `test_unexpected_normalization_errors_are_dead_lettered_without_details` | AsyncFunctionDef | 166 | `broken:169` |
| `test_dead_letter_outages_are_retried` | AsyncFunctionDef | 182 | — |
| `test_database_outages_are_retried_without_dead_lettering` | AsyncFunctionDef | 195 | — |
| `test_a_failed_publish_rolls_the_rows_back_and_the_retry_publishes` | AsyncFunctionDef | 207 | — |
| `test_publish_timeouts_are_retried` | AsyncFunctionDef | 219 | — |
| `test_a_lost_commit_republishes_but_stores_once` | AsyncFunctionDef | 228 | — |
| `test_an_ambiguous_commit_that_succeeded_is_not_published_twice` | AsyncFunctionDef | 238 | — |
| `test_a_poison_event_is_isolated_and_dead_lettered` | AsyncFunctionDef | 248 | — |
| `test_unknown_failures_are_retried_a_bounded_number_of_times` | AsyncFunctionDef | 268 | — |
| `test_outages_during_isolation_are_still_retried` | AsyncFunctionDef | 279 | — |
| `test_stopping_during_an_outage_leaves_the_batch_unsettled` | AsyncFunctionDef | 289 | `stop_soon:293` |
| `test_backoff_grows_and_is_capped` | AsyncFunctionDef | 307 | `recording_pause:312` |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/errors.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `tests/unit/events/canonical/samples.py`
- `tests/unit/kafka/fakes.py`
- `tests/unit/normalizer/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `uuid` (السطر 4)
- `pytest` (السطر 6)
- `apps.normalizer.errors` (السطر 8)
- `packages.events.canonical` (السطر 9)
- `packages.kafka` (السطر 10)
- `tests.unit.events.canonical.samples` (السطر 11)
- `tests.unit.kafka.fakes` (السطر 12)
- `tests.unit.normalizer.fakes` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `9a44a68a3712eb3a5aa9d7dce002eb5c0546200dcaffbc56a3edd1416119a5a3`.
