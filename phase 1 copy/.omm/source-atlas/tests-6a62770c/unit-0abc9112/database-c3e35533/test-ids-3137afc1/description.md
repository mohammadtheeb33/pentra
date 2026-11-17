# `tests/unit/database/test_ids.py`

ملف Python: 33 سطراً. الوحدة: `tests.unit.database.test_ids`.

وصف المصدر الأصلي:

> Time-ordered UUIDv7 row identifiers.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_version_and_variant` | FunctionDef | 8 | — |
| `test_embeds_the_current_unix_milliseconds` | FunctionDef | 15 | — |
| `test_later_ids_sort_after_earlier_ones` | FunctionDef | 23 | — |
| `test_ids_are_unique` | FunctionDef | 32 | — |

## الاعتماديات المحلية المباشرة

- `packages/database/__init__.py`

## الواردات المصرح بها

- `time` (السطر 3)
- `packages.database` (السطر 5)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `780c85ffe022bfc388348048b25f0bc341e5f7616c547cb387e49c17dd6a8072`.
