# `scripts/lab_phase1.py`

ملف Python: 372 سطراً. الوحدة: `scripts.lab_phase1`.

وصف المصدر الأصلي:

> Phase 1 real-data lab: start it, run the Windows agent against it, and report results.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_lab_secrets` | FunctionDef | 44 | — |
| `_database_url` | FunctionDef | 60 | — |
| `_host_environment` | FunctionDef | 64 | — |
| `_run` | FunctionDef | 79 | — |
| `_compose` | FunctionDef | 84 | — |
| `up` | FunctionDef | 88 | — |
| `_windows_agent_environment` | FunctionDef | 99 | — |
| `_agent_command` | FunctionDef | 122 | — |
| `windows_agent` | FunctionDef | 126 | — |
| `_start_windows_agent` | FunctionDef | 132 | — |
| `_docker` | FunctionDef | 142 | — |
| `_running` | FunctionDef | 153 | — |
| `scenario` | FunctionDef | 157 | `mark:172` |
| `_database_report` | AsyncFunctionDef | 225 | — |
| `_kafka_report` | AsyncFunctionDef | 302 | — |
| `report` | FunctionDef | 323 | — |
| `down` | FunctionDef | 335 | — |
| `main` | FunctionDef | 341 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `argparse` (السطر 17)
- `asyncio` (السطر 18)
- `json` (السطر 19)
- `os` (السطر 20)
- `secrets` (السطر 21)
- `subprocess` (السطر 22)
- `sys` (السطر 23)
- `time` (السطر 24)
- `datetime` (السطر 25)
- `pathlib` (السطر 26)
- `typing` (السطر 27)
- `sqlalchemy` (السطر 226)
- `sqlalchemy.ext.asyncio` (السطر 227)
- `aiokafka` (السطر 303)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `998fcb580c927269c22a02fc79456986d5f9db3ac3cdc1e3e1dd05aef7984b61`.
