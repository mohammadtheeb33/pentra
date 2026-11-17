# `tests/unit/agent/test_spool.py`

ملف Python: 177 سطراً. الوحدة: `tests.unit.agent.test_spool`.

وصف المصدر الأصلي:

> Durable spool: FIFO, capacity, deduplication, checkpoints and quarantine.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_records` | FunctionDef | 13 | — |
| `test_events_come_out_in_arrival_order` | AsyncFunctionDef | 17 | — |
| `test_peek_does_not_remove_and_acknowledge_does` | AsyncFunctionDef | 29 | — |
| `test_events_survive_reopening` | AsyncFunctionDef | 42 | — |
| `test_capacity_is_enforced_without_partial_writes` | AsyncFunctionDef | 55 | — |
| `test_capacity_frees_up_after_acknowledgement` | AsyncFunctionDef | 70 | — |
| `test_duplicates_are_skipped_and_do_not_use_capacity` | AsyncFunctionDef | 80 | — |
| `test_checkpoints_are_committed_with_their_events` | AsyncFunctionDef | 90 | — |
| `test_quarantine_keeps_rejected_events_with_their_reason` | AsyncFunctionDef | 100 | — |
| `test_quarantine_overflow_is_counted_persistently` | AsyncFunctionDef | 116 | — |
| `test_concurrent_appends_respect_capacity` | AsyncFunctionDef | 129 | — |
| `test_capacity_must_be_positive` | FunctionDef | 140 | — |
| `test_a_corrupt_spool_is_preserved_and_replaced` | AsyncFunctionDef | 145 | — |
| `test_a_healthy_spool_is_opened_as_is` | AsyncFunctionDef | 166 | — |
| `_corrupt_copies` | FunctionDef | 176 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/spool.py`
- `tests/unit/agent/fakes.py`
- `tests/unit/log_capture.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `pathlib` (السطر 4)
- `pytest` (السطر 6)
- `apps.agent.spool` (السطر 8)
- `tests.unit.agent.fakes` (السطر 9)
- `tests.unit.log_capture` (السطر 10)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `8a7e860909f77ca4926a2c518974ba9db9da3b3959767f50e46cdf224f156bd4`.
