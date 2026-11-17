# `apps/agent/collectors/base.py`

ملف Python: 59 سطراً. الوحدة: `apps.agent.collectors.base`.

وصف المصدر الأصلي:

> Collector interface.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `EventSink` | ClassDef | 19 | `submit:22`, `checkpoint:28` |
| `Collector` | ClassDef | 33 | `name:37`, `run:41` |
| `CollectorContext` | ClassDef | 47 | `agent_id:53`, `source_name:57` |

## الاعتماديات المحلية المباشرة

- `apps/agent/identity.py`
- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `collections.abc` (السطر 9)
- `dataclasses` (السطر 10)
- `typing` (السطر 11)
- `apps.agent.identity` (السطر 13)
- `packages.events.canonical` (السطر 14)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `1ebfc9528ccd84ca9cde182765296de304b01c829a03df6da184cb0463e09937`.
