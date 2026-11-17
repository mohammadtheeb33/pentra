# `apps/api/rate_limit.py`

ملف Python: 193 سطراً. الوحدة: `apps.api.rate_limit`.

وصف المصدر الأصلي:

> Rate limiting architecture of the ingestion API.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `RateLimitDecision` | ClassDef | 33 | `headers:42` |
| `RateLimiter` | ClassDef | 51 | `acquire:54` |
| `_Bucket` | ClassDef | 60 | — |
| `TokenBucketRateLimiter` | ClassDef | 65 | `__init__:73`, `from_settings:90`, `acquire:97` |
| `RedisRateLimiter` | ClassDef | 124 | `__init__:136`, `acquire:161` |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/redis/__init__.py`

## الواردات المصرح بها

- `logging` (السطر 14)
- `math` (السطر 15)
- `time` (السطر 16)
- `collections` (السطر 17)
- `collections.abc` (السطر 18)
- `dataclasses` (السطر 19)
- `typing` (السطر 20)
- `packages.config` (السطر 22)
- `packages.redis` (السطر 23)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `4a0b08ea747dd6086181415b64bf4dace48a37eb63a8c41f0cda95b525876f23`.
