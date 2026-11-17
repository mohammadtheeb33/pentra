# `packages/events/validation.py`

ملف Python: 196 سطراً. الوحدة: `packages.events.validation`.

وصف المصدر الأصلي:

> Validation and normalization helpers shared by ADIS event schemas.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `reject_numeric_timestamp` | FunctionDef | 32 | — |
| `_is_number` | FunctionDef | 46 | — |
| `to_utc` | FunctionDef | 54 | — |
| `parse_ip_address` | FunctionDef | 59 | — |
| `make_storable` | FunctionDef | 82 | — |
| `observed_text` | FunctionDef | 87 | `normalize:90` |
| `lower_if_str` | FunctionDef | 96 | — |
| `normalize_key` | FunctionDef | 101 | — |
| `json_metadata` | FunctionDef | 106 | `convert:129`, `convert_mapping:166`, `validate:183` |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `json` (السطر 14)
- `math` (السطر 15)
- `re` (السطر 16)
- `collections.abc` (السطر 17)
- `datetime` (السطر 18)
- `enum` (السطر 19)
- `ipaddress` (السطر 20)
- `typing` (السطر 21)
- `uuid` (السطر 22)
- `pydantic` (السطر 24)
- `pydantic_core` (السطر 25)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `99231fc98f44fdd535a38e3decf371a0e43dd4a098e613a13c9b7a445faf54f3`.
