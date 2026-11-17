# `apps/agent/identity.py`

ملف Python: 147 سطراً. الوحدة: `apps.agent.identity`.

وصف المصدر الأصلي:

> Stable agent identity.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `IdentityError` | ClassDef | 34 | — |
| `AgentIdentity` | ClassDef | 39 | — |
| `prepare_data_directory` | FunctionDef | 50 | — |
| `_restrict_windows_acl` | FunctionDef | 63 | — |
| `load_or_create_agent_id` | FunctionDef | 91 | — |
| `_read_agent_id` | FunctionDef | 117 | — |
| `build_identity` | FunctionDef | 134 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/settings.py`

## الواردات المصرح بها

- `logging` (السطر 9)
- `os` (السطر 10)
- `platform` (السطر 11)
- `re` (السطر 12)
- `shutil` (السطر 13)
- `socket` (السطر 14)
- `subprocess` (السطر 15)
- `dataclasses` (السطر 16)
- `importlib.metadata` (السطر 17)
- `pathlib` (السطر 18)
- `typing` (السطر 19)
- `uuid` (السطر 20)
- `apps.agent.settings` (السطر 22)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `e1ef8f4b4e2c839632c5caa386468dcfdeca44fc892cf0f3483ff4968bd62952`.
