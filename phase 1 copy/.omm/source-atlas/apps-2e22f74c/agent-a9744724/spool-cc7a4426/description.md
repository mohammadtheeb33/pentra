# `apps/agent/spool.py`

ملف Python: 442 سطراً. الوحدة: `apps.agent.spool`.

وصف المصدر الأصلي:

> Durable local spool: events wait here until the server acknowledges them.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `SpooledEvent` | ClassDef | 66 | — |
| `AppendResult` | ClassDef | 75 | — |
| `QuarantineResult` | ClassDef | 83 | — |
| `SpoolStats` | ClassDef | 91 | — |
| `SpoolFullError` | ClassDef | 100 | `__init__:103` |
| `Spool` | ClassDef | 110 | `__init__:117`, `open:153`, `encryption:187`, `capacity:192`, `append:198`, `peek:211`, `acknowledge:215`, `quarantine:219`, `checkpoint:223`, `set_checkpoint:227`, `stats:231`, `quarantined:235`, `close:239`, `__enter__:244`, `__exit__:247`, `_append:257`, `_peek:286`, `_acknowledge:309`, `_quarantine:320`, `_checkpoint:346`, `_stats:353`, `_quarantined:365`, `_check_key:372`, `_transaction:392`, `_count:396`, `_existing_ids:401` |
| `_Transaction` | ClassDef | 413 | `__init__:416`, `__enter__:419`, `__exit__:423` |
| `_chunks` | FunctionDef | 432 | — |
| `_set_aside` | FunctionDef | 436 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/spool_crypto.py`

## الواردات المصرح بها

- `asyncio` (السطر 25)
- `logging` (السطر 26)
- `sqlite3` (السطر 27)
- `threading` (السطر 28)
- `time` (السطر 29)
- `collections.abc` (السطر 30)
- `dataclasses` (السطر 31)
- `datetime` (السطر 32)
- `pathlib` (السطر 33)
- `types` (السطر 34)
- `typing` (السطر 35)
- `apps.agent.spool_crypto` (السطر 37)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `cb7aa308b0c840dd86e860da381dbd4b1ae8582221ad8d51f98a09c30c1f4ea7`.
