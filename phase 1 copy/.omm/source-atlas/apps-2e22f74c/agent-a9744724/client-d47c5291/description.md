# `apps/agent/client.py`

ملف Python: 231 سطراً. الوحدة: `apps.agent.client`.

وصف المصدر الأصلي:

> HTTP client for the ADIS ingestion API.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Outcome` | ClassDef | 24 | — |
| `SendResult` | ClassDef | 46 | — |
| `IngestSender` | ClassDef | 70 | `send_batch:73`, `send_event:77` |
| `IngestApiClient` | ClassDef | 82 | `__init__:85`, `send_batch:106`, `send_event:111`, `close:115`, `__aenter__:119`, `__aexit__:122`, `_post:130` |
| `_classify` | FunctionDef | 143 | — |
| `_json` | FunctionDef | 188 | — |
| `_indices` | FunctionDef | 195 | — |
| `_reasons` | FunctionDef | 205 | — |
| `_retry_after` | FunctionDef | 224 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `logging` (السطر 7)
- `collections.abc` (السطر 8)
- `dataclasses` (السطر 9)
- `enum` (السطر 10)
- `types` (السطر 11)
- `typing` (السطر 12)
- `uuid` (السطر 13)
- `httpx2` (السطر 15)
- `pydantic` (السطر 16)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `ea38a6aa251204be3227c51ae3c4491ad08b6cdddaf005853197a052bcb5ed4f`.
