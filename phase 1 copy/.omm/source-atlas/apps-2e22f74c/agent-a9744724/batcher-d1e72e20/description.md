# `apps/agent/batcher.py`

ملف Python: 199 سطراً. الوحدة: `apps.agent.batcher`.

وصف المصدر الأصلي:

> Sender: drains the spool to the ingestion API in batches.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Batcher` | ClassDef | 28 | `__init__:31`, `wake:50`, `batch_size:55`, `run:59`, `flush:65`, `_handle:82`, `_settle:127`, `_isolate:151`, `_quarantine:173`, `_pause:190` |

## الاعتماديات المحلية المباشرة

- `apps/agent/backoff.py`
- `apps/agent/client.py`
- `apps/agent/spool.py`

## الواردات المصرح بها

- `asyncio` (السطر 17)
- `logging` (السطر 18)
- `collections.abc` (السطر 19)
- `apps.agent.backoff` (السطر 21)
- `apps.agent.client` (السطر 22)
- `apps.agent.spool` (السطر 23)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `22646f3ef357ef0d8a0ff38f5d814188a3c759bf59a88e023a7fb3855dc69d31`.
