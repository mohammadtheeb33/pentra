# `tests/unit/config/test_documentation.py`

ملف Python: 49 سطراً. الوحدة: `tests.unit.config.test_documentation`.

وصف المصدر الأصلي:

> Every variable must be documented, and ``.env.example`` must be valid and secret-free.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_env_example` | FunctionDef | 21 | — |
| `test_supported_variable_is_listed_in_env_example` | FunctionDef | 32 | — |
| `test_env_example_variable_is_documented_in_development_guide` | FunctionDef | 37 | — |
| `test_secret_has_no_value_in_env_example` | FunctionDef | 42 | — |
| `test_env_example_values_are_valid` | FunctionDef | 46 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`

## الواردات المصرح بها

- `shutil` (السطر 3)
- `pathlib` (السطر 4)
- `pytest` (السطر 6)
- `packages.config` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `bc1eb939fc3a6376f45a66aef14c42ad73c20cf50830f3f62dbd30c0f667a5fd`.
