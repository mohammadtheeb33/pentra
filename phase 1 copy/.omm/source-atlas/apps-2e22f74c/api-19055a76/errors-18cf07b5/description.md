# `apps/api/errors.py`

ملف Python: 158 سطراً. الوحدة: `apps.api.errors`.

وصف المصدر الأصلي:

> Error responses of the ingestion API.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `ErrorCode` | ClassDef | 22 | — |
| `EventError` | ClassDef | 43 | — |
| `ErrorBody` | ClassDef | 51 | — |
| `ErrorResponse` | ClassDef | 60 | — |
| `ApiError` | ClassDef | 66 | `__init__:69` |
| `error_response` | FunctionDef | 86 | — |
| `internal_error_body` | FunctionDef | 105 | — |
| `install_error_handlers` | FunctionDef | 117 | `handle_api_error:120`, `handle_http_error:130`, `handle_request_validation:143` |

## الاعتماديات المحلية المباشرة

- `packages/observability/__init__.py`

## الواردات المصرح بها

- `json` (السطر 8)
- `collections.abc` (السطر 9)
- `enum` (السطر 10)
- `http` (السطر 11)
- `fastapi` (السطر 13)
- `fastapi.exceptions` (السطر 14)
- `fastapi.responses` (السطر 15)
- `pydantic` (السطر 16)
- `starlette.exceptions` (السطر 17)
- `packages.observability` (السطر 19)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `220c7f7cfa0401f085196d80cd5709e29d1e8abccb148b10c189b9f56326ed53`.
