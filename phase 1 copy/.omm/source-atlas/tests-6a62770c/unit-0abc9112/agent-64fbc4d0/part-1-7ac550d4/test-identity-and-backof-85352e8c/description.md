# `tests/unit/agent/test_identity_and_backoff.py`

ملف Python: 114 سطراً. الوحدة: `tests.unit.agent.test_identity_and_backoff`.

وصف المصدر الأصلي:

> Stable identity and retry backoff.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `test_agent_id_is_created_once_and_stays_stable` | FunctionDef | 23 | — |
| `test_corrupt_identity_is_never_replaced` | FunctionDef | 31 | — |
| `test_interrupted_creation_is_completed` | FunctionDef | 40 | — |
| `test_identity_file_is_private` | FunctionDef | 50 | — |
| `test_identity_describes_the_host` | FunctionDef | 56 | — |
| `test_backoff_doubles_up_to_the_cap_and_resets` | FunctionDef | 69 | — |
| `test_backoff_always_waits_half_the_ceiling` | FunctionDef | 81 | — |
| `test_invalid_backoff` | FunctionDef | 95 | — |
| `test_data_directory_is_private_on_windows` | FunctionDef | 101 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/backoff.py`
- `apps/agent/identity.py`
- `tests/unit/agent/fakes.py`

## الواردات المصرح بها

- `os` (السطر 3)
- `platform` (السطر 4)
- `shutil` (السطر 5)
- `subprocess` (السطر 6)
- `pathlib` (السطر 7)
- `uuid` (السطر 8)
- `pytest` (السطر 10)
- `apps.agent.backoff` (السطر 12)
- `apps.agent.identity` (السطر 13)
- `tests.unit.agent.fakes` (السطر 20)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `7b4a830518478339ed4c1572785c0fa6ededacd5db5c4e4fa8c05fca0f60e30c`.
