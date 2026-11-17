# `tests/unit/kafka/test_topics.py`

ملف Python: 76 سطراً. الوحدة: `tests.unit.kafka.test_topics`.

وصف المصدر الأصلي:

> Topic catalogue and creation parameters.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_settings` | FunctionDef | 18 | — |
| `test_initial_topics` | FunctionDef | 22 | — |
| `test_every_topic_is_described` | FunctionDef | 32 | — |
| `test_specs_follow_settings` | FunctionDef | 36 | — |
| `test_min_insync_replicas` | FunctionDef | 58 | — |
| `test_every_canonical_category_has_a_raw_telemetry_topic` | FunctionDef | 64 | — |
| `test_accepted_telemetry_never_bypasses_normalization` | FunctionDef | 73 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`

## الواردات المصرح بها

- `pytest` (السطر 3)
- `packages.config` (السطر 5)
- `packages.events.canonical` (السطر 6)
- `packages.kafka` (السطر 7)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `8c6d7582d75475a2d3bf65e3aafc107816143d55e8432b389cb3c594f0d1bde6`.
