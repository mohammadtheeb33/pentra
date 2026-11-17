# `tests/integration/database/test_event_pagination.py`

ملف Python: 105 سطراً. الوحدة: `tests.integration.database.test_event_pagination`.

وصف المصدر الأصلي:

> Keyset pagination of stored events beyond the per-query limit, on real PostgreSQL.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_events` | FunctionDef | 24 | — |
| `_stored` | AsyncFunctionDef | 34 | — |
| `_keys` | FunctionDef | 40 | — |
| `test_host_pages_cover_every_event_once_newest_first` | AsyncFunctionDef | 44 | — |
| `test_time_range_pages_in_both_directions` | AsyncFunctionDef | 64 | `read_all:68` |
| `test_events_inserted_meanwhile_never_shift_a_page` | AsyncFunctionDef | 88 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/__init__.py`
- `packages/database/models/__init__.py`
- `packages/database/repositories/__init__.py`
- `packages/events/canonical/__init__.py`
- `tests/unit/events/canonical/samples.py`

## الواردات المصرح بها

- `datetime` (السطر 3)
- `pytest` (السطر 5)
- `packages.database` (السطر 7)
- `packages.database.models` (السطر 8)
- `packages.database.repositories` (السطر 9)
- `packages.events.canonical` (السطر 14)
- `tests.unit.events.canonical.samples` (السطر 15)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `0915ee268d1494bd7ffecbd7a5856c36449000ebfc86bf42543e3d486a724b46`.
