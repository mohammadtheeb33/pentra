# `apps/agent/spool_crypto.py`

ملف Python: 261 سطراً. الوحدة: `apps.agent.spool_crypto`.

وصف المصدر الأصلي:

> Encryption at rest for the agent spool.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `SpoolKeyError` | ClassDef | 45 | — |
| `PayloadCipher` | ClassDef | 49 | `description:53`, `seal:57`, `open:61` |
| `NoEncryption` | ClassDef | 70 | `seal:75`, `open:79` |
| `AesGcmCipher` | ClassDef | 90 | `__init__:93`, `seal:99`, `open:104` |
| `SpoolKey` | ClassDef | 121 | — |
| `spool_cipher` | FunctionDef | 128 | — |
| `decode_key` | FunctionDef | 158 | — |
| `load_or_create_key` | FunctionDef | 175 | — |
| `_set_aside` | FunctionDef | 204 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `base64` (السطر 20)
- `binascii` (السطر 21)
- `logging` (السطر 22)
- `os` (السطر 23)
- `sys` (السطر 24)
- `dataclasses` (السطر 25)
- `datetime` (السطر 26)
- `pathlib` (السطر 27)
- `typing` (السطر 28)
- `cryptography.exceptions` (السطر 30)
- `cryptography.hazmat.primitives.ciphers.aead` (السطر 31)
- `pydantic` (السطر 32)
- `ctypes` (السطر 211)
- `ctypes` (السطر 212)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `8241bd8385a32c0d30e5626b0efea4e16c41f0f779d8f043ca647b48f3285f7d`.
