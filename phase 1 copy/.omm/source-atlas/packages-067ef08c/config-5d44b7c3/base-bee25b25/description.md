# `packages/config/base.py`

ملف Python: 152 سطراً. الوحدة: `packages.config.base`.

وصف المصدر الأصلي:

> Shared settings base class and environment rules.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Environment` | ClassDef | 11 | `allows_development_defaults:20` |
| `DevelopmentDefault` | ClassDef | 25 | `__repr__:34` |
| `_ExplicitValueRequired` | ClassDef | 41 | — |
| `ADISSettings` | ClassDef | 50 | `development_default_fields:83`, `secret_fields:92`, `required_secret_fields:101`, `redacted:109`, `_normalize_app_env:118`, `_require_explicit_values_in_strict_environments:123`, `_reject_unset_development_defaults:145` |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `enum` (السطر 3)
- `typing` (السطر 4)
- `pydantic` (السطر 6)
- `pydantic_core` (السطر 7)
- `pydantic_settings` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `621a97ab854210cf8a70170f4425a885a884387ffd044057c216e3e1e7e155f9`.
