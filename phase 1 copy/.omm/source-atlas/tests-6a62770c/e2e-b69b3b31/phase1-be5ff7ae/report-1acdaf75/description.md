# `tests/e2e/phase1/report.py`

ملف Python: 177 سطراً. الوحدة: `tests.e2e.phase1.report`.

وصف المصدر الأصلي:

> Markdown and JSON rendering of a verification run.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `render_markdown` | FunctionDef | 26 | — |
| `render_json` | FunctionDef | 116 | `figures:120` |
| `_row` | FunctionDef | 155 | — |
| `_ms` | FunctionDef | 170 | — |
| `_counts` | FunctionDef | 176 | — |

## الاعتماديات المحلية المباشرة

- `tests/e2e/phase1/ledger.py`
- `tests/e2e/phase1/verification.py`

## الواردات المصرح بها

- `json` (السطر 3)
- `collections.abc` (السطر 4)
- `dataclasses` (السطر 5)
- `typing` (السطر 6)
- `tests.e2e.phase1.ledger` (السطر 8)
- `tests.e2e.phase1.verification` (السطر 9)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `54314095058e4c0800fc449f2121ef910c5add3c2964036ac4aa2f5505fb0316`.
