# `tests/unit/events/canonical/test_schema_contract.py`

ملف Python: 60 سطراً. الوحدة: `tests.unit.events.canonical.test_schema_contract`.

وصف المصدر الأصلي:

> The committed JSON Schema is the published contract and must match the models.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_committed` | FunctionDef | 13 | — |
| `test_committed_schema_matches_the_models` | FunctionDef | 20 | — |
| `test_every_category_is_in_the_discriminator` | FunctionDef | 28 | — |
| `test_required_fields_are_published` | FunctionDef | 53 | — |

## الاعتماديات المحلية المباشرة

- `packages/events/canonical/__init__.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `pathlib` (السطر 4)
- `pytest` (السطر 6)
- `packages.events.canonical` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `9c9d8d2ed6db17f3800b64dfcb88a9f051c28e0c6359d4935de877097f7a78f3`.
