# `apps/normalizer/pipeline.py`

ملف Python: 628 سطراً. الوحدة: `apps.normalizer.pipeline`.

وصف المصدر الأصلي:

> Batch processing of accepted telemetry: normalize, deduplicate, store, publish.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `DeadLetterSink` | ClassDef | 86 | `publish:89` |
| `PipelineStats` | ClassDef | 103 | — |
| `_Accepted` | ClassDef | 129 | `event:135`, `event_id:139` |
| `_Rejected` | ClassDef | 144 | — |
| `_Written` | ClassDef | 154 | — |
| `_WriteResult` | ClassDef | 162 | — |
| `NormalizationPipeline` | ClassDef | 169 | `__init__:188`, `__call__:218`, `_normalize:255`, `_note_quirks:298`, `_store_and_publish:320`, `_store_and_publish_each:339`, `_write:368`, `_dead_letter:399`, `_log_lifecycle:427`, `_count:457`, `_attempt:486`, `_pause:522` |
| `_written` | FunctionDef | 535 | — |
| `_conflict` | FunctionDef | 542 | — |
| `_ids` | FunctionDef | 548 | — |
| `_first_occurrences` | FunctionDef | 552 | — |
| `_content` | FunctionDef | 565 | — |
| `_same_content` | FunctionDef | 574 | — |
| `_matches_stored` | FunctionDef | 580 | — |
| `_registration` | FunctionDef | 584 | — |
| `_last_seen` | FunctionDef | 614 | — |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/errors.py`
- `apps/normalizer/metrics.py`
- `apps/normalizer/normalization.py`
- `apps/normalizer/publisher.py`
- `apps/normalizer/store.py`
- `packages/database/models/agents.py`
- `packages/database/repositories/__init__.py`
- `packages/events/__init__.py`
- `packages/events/agents.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `packages/kafka/dead_letter.py`
- `packages/kafka/retry.py`
- `packages/observability/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 32)
- `json` (السطر 33)
- `logging` (السطر 34)
- `time` (السطر 35)
- `collections.abc` (السطر 36)
- `dataclasses` (السطر 37)
- `datetime` (السطر 38)
- `functools` (السطر 39)
- `typing` (السطر 40)
- `uuid` (السطر 41)
- `apps.normalizer.errors` (السطر 43)
- `apps.normalizer.metrics` (السطر 49)
- `apps.normalizer.normalization` (السطر 50)
- `apps.normalizer.publisher` (السطر 56)
- `apps.normalizer.store` (السطر 57)
- `packages.database.models.agents` (السطر 58)
- `packages.database.repositories` (السطر 59)
- `packages.events` (السطر 60)
- `packages.events.canonical` (السطر 61)
- `packages.kafka` (السطر 62)
- `packages.kafka.dead_letter` (السطر 71)
- `packages.kafka.retry` (السطر 72)
- `packages.observability` (السطر 73)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `a05446dfa21fb4cf4a374f1c3e0ef70cf0fa4c057243eb738f59ad70c83e783f`.
