# `apps/agent/collectors/tail.py`

ملف Python: 300 سطراً. الوحدة: `apps.agent.collectors.tail`.

وصف المصدر الأصلي:

> Checkpointed reading of append-only line files (log files, GoFlow2 output, audit log, eBPF).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `TailPosition` | ClassDef | 44 | `encode:56`, `decode:70` |
| `TailSource` | ClassDef | 87 | — |
| `TailChunk` | ClassDef | 99 | — |
| `locate` | FunctionDef | 107 | — |
| `read_lines` | FunctionDef | 141 | — |
| `LineTail` | ClassDef | 175 | `__init__:178`, `read:183` |
| `_fingerprint` | FunctionDef | 211 | — |
| `_head_matches` | FunctionDef | 222 | — |
| `_head` | FunctionDef | 234 | — |
| `_previous` | FunctionDef | 242 | — |
| `_unread` | FunctionDef | 275 | — |
| `_siblings` | FunctionDef | 282 | — |
| `_moved` | FunctionDef | 296 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `asyncio` (السطر 22)
- `hashlib` (السطر 23)
- `json` (السطر 24)
- `logging` (السطر 25)
- `os` (السطر 26)
- `time` (السطر 27)
- `dataclasses` (السطر 28)
- `pathlib` (السطر 29)
- `typing` (السطر 30)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `648e5efeb3bd043976e3018bafbd8c6034c8a2b6c1bf1fc49dd609f5a7c932c8`.
