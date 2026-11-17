# `tests/e2e/phase1/ledger.py`

ملف Python: 195 سطراً. الوحدة: `tests.e2e.phase1.ledger`.

وصف المصدر الأصلي:

> What the verification sent and observed, and the metrics derived from it.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `Outcome` | ClassDef | 10 | — |
| `Submission` | ClassDef | 19 | — |
| `DeadLetterSeen` | ClassDef | 36 | — |
| `Observations` | ClassDef | 46 | `publication_count:53`, `first_published:57` |
| `Check` | ClassDef | 64 | — |
| `ScenarioResult` | ClassDef | 73 | `check:85`, `passed:90`, `unique_accepted:94` |
| `Metrics` | ClassDef | 104 | `e2e_p50:120`, `e2e_p95:125`, `accept_p50:130`, `accept_p95:135` |
| `metrics` | FunctionDef | 140 | — |
| `percentile` | FunctionDef | 188 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `math` (السطر 3)
- `collections.abc` (السطر 4)
- `dataclasses` (السطر 5)
- `enum` (السطر 6)
- `uuid` (السطر 7)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `04259ff164d918d981c7944eeea97912a5faf5ee6bec3e62f917e94c9d51ca7f`.
