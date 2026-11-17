# `tests/unit/normalizer/fakes.py`

ملف Python: 264 سطراً. الوحدة: `tests.unit.normalizer.fakes`.

وصف المصدر الأصلي:

> Test doubles for the normalization pipeline.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `envelope_of` | FunctionDef | 34 | — |
| `raw_envelope` | FunctionDef | 39 | — |
| `record_of` | FunctionDef | 51 | — |
| `transient_error` | FunctionDef | 71 | — |
| `_DriverError` | ClassDef | 76 | — |
| `data_error` | FunctionDef | 80 | — |
| `MemoryEventStore` | ClassDef | 86 | `unit_of_work:108` |
| `MemoryWriter` | ClassDef | 125 | `apply:133`, `find_payloads:141`, `register_agents:148`, `touch_agents:153`, `store_events_batch:156` |
| `RecordingPublisher` | ClassDef | 176 | `publish:183`, `events:190`, `event_ids:194` |
| `DeadLetter` | ClassDef | 199 | — |
| `RecordingDeadLetter` | ClassDef | 211 | `publish:217`, `error_types:233` |
| `Harness` | ClassDef | 238 | `__post_init__:250` |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/metrics.py`
- `apps/normalizer/normalization.py`
- `apps/normalizer/pipeline.py`
- `packages/database/repositories/__init__.py`
- `packages/events/__init__.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`
- `packages/kafka/dead_letter.py`
- `tests/unit/kafka/fakes.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `collections.abc` (السطر 4)
- `contextlib` (السطر 5)
- `dataclasses` (السطر 6)
- `datetime` (السطر 7)
- `typing` (السطر 8)
- `uuid` (السطر 9)
- `sqlalchemy.exc` (السطر 11)
- `apps.normalizer.metrics` (السطر 13)
- `apps.normalizer.normalization` (السطر 14)
- `apps.normalizer.pipeline` (السطر 15)
- `packages.database.repositories` (السطر 16)
- `packages.events` (السطر 17)
- `packages.events.canonical` (السطر 18)
- `packages.kafka` (السطر 19)
- `packages.kafka.dead_letter` (السطر 20)
- `tests.unit.kafka.fakes` (السطر 21)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `7467ddf6c0897f6074c092236dbc7c8a59510a69245b77011e5f7901b5bf1b7c`.
