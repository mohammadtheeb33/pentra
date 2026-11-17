# `packages/config/loader.py`

ملف Python: 82 سطراً. الوحدة: `packages.config.loader`.

وصف المصدر الأصلي:

> Fail-fast settings loading with errors that never expose configuration values.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `ConfigurationIssue` | ClassDef | 12 | `__str__:23` |
| `ConfigurationError` | ClassDef | 27 | `__init__:34`, `variables:41`, `from_validation_error:46` |
| `load_settings` | FunctionDef | 63 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/base.py`

## الواردات المصرح بها

- `dataclasses` (السطر 3)
- `typing` (السطر 4)
- `pydantic` (السطر 6)
- `packages.config.base` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `27829feadaf48e738c81de59d7cf78d2c235774a7eec8e8bb98458e448dd3e1e`.
