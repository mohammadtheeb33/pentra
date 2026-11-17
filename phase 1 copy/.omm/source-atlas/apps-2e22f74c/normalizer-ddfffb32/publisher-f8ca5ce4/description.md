# `apps/normalizer/publisher.py`

ملف Python: 50 سطراً. الوحدة: `apps.normalizer.publisher`.

وصف المصدر الأصلي:

> Publication of normalized events to ``adis.security.events``.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `NormalizedEventPublisher` | ClassDef | 12 | `publish:15` |
| `KafkaNormalizedEventPublisher` | ClassDef | 20 | `__init__:30`, `publish:37` |

## الاعتماديات المحلية المباشرة

- `apps/normalizer/normalization.py`
- `packages/events/canonical/__init__.py`
- `packages/kafka/__init__.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `collections.abc` (السطر 4)
- `typing` (السطر 5)
- `apps.normalizer.normalization` (السطر 7)
- `packages.events.canonical` (السطر 8)
- `packages.kafka` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `f8b8d4492cad7a1c9f4366a7f7148da7a8b56da23b049e1a9b6c5b68a1a4a49a`.
