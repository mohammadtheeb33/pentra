# `apps/normalizer/errors.py`

ملف Python: 55 سطراً. الوحدة: `apps.normalizer.errors`.

وصف المصدر الأصلي:

> Errors of the normalization pipeline and how failures are classified.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `NormalizationError` | ClassDef | 16 | — |
| `PersistenceError` | ClassDef | 24 | `from_error:32` |
| `ConflictingDuplicateError` | ClassDef | 39 | `__init__:47` |
| `is_transient_error` | FunctionDef | 51 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/errors.py`
- `packages/kafka/__init__.py`

## الواردات المصرح بها

- `typing` (السطر 10)
- `packages.database.errors` (السطر 12)
- `packages.kafka` (السطر 13)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `798f761f7a93a262f446cdb997a2a747d90ce3317d746d71db3e1bfd9f9a42f0`.
