# `packages/kafka/topics.py`

ملف Python: 100 سطراً. الوحدة: `packages.kafka.topics`.

وصف المصدر الأصلي:

> ADIS topic catalogue and per-environment topic configuration.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Topic` | ClassDef | 13 | — |
| `telemetry_topic` | FunctionDef | 51 | — |
| `TopicSpec` | ClassDef | 57 | — |
| `topic_specs` | FunctionDef | 73 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `dataclasses` (السطر 3)
- `enum` (السطر 4)
- `typing` (السطر 5)
- `packages.config` (السطر 7)
- `packages.events.canonical` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `8aefe5a331a1b9f95cf035004c2766eebf16ce4f848460fa5199f4d3cd3d8afe`.
