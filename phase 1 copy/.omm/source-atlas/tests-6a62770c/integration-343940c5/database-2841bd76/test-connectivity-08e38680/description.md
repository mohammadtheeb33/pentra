# `tests/integration/database/test_connectivity.py`

ملف Python: 127 سطراً. الوحدة: `tests.integration.database.test_connectivity`.

وصف المصدر الأصلي:

> Connectivity, transactions, the session dependency and repositories on real PostgreSQL.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_ScratchBase` | ClassDef | 16 | — |
| `ScratchItem` | ClassDef | 20 | — |
| `ScratchItemRepository` | ClassDef | 29 | — |
| `_ids` | AsyncFunctionDef | 35 | — |
| `_insert_then_fail` | AsyncFunctionDef | 40 | — |
| `test_health_check_succeeds` | AsyncFunctionDef | 46 | — |
| `test_session_round_trip_reports_application_name` | AsyncFunctionDef | 53 | — |
| `test_transaction_commits_on_success_and_rolls_back_on_error` | AsyncFunctionDef | 69 | — |
| `test_session_dependency_commits_after_consumer_finishes` | AsyncFunctionDef | 81 | — |
| `test_session_dependency_rolls_back_when_consumer_fails` | AsyncFunctionDef | 94 | — |
| `scratch_items` | AsyncFunctionDef | 108 | — |
| `test_repository_round_trip` | AsyncFunctionDef | 119 | — |

## الاعتماديات المحلية المباشرة

- `packages/config/__init__.py`
- `packages/database/__init__.py`

## الواردات المصرح بها

- `collections.abc` (السطر 3)
- `urllib.parse` (السطر 4)
- `pytest` (السطر 6)
- `sqlalchemy` (السطر 7)
- `sqlalchemy.orm` (السطر 8)
- `packages.config` (السطر 10)
- `packages.database` (السطر 11)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `bf4170ecf6a72ce5ddc7a5b5184282020649ddf59dcecf2f4dff1c9a94930917`.
