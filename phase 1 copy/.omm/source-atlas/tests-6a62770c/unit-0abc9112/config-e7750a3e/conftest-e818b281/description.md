# `tests/unit/config/conftest.py`

ملف Python: 65 سطراً. الوحدة: `tests.unit.config.conftest`.

وصف المصدر الأصلي:

> Fixtures isolating configuration tests from the developer's shell and ``.env`` file.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `isolated_environment` | FunctionDef | 32 | — |
| `secrets` | FunctionDef | 41 | — |
| `explicit_values` | FunctionDef | 49 | — |
| `load_error` | FunctionDef | 57 | `load:60` |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `pathlib` (السطر 4)
- `pytest` (السطر 6)
- `packages.config` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `139257973005016b3638a9e1989c6120f28ee2409c29d286194ad2acf740b16d`.
