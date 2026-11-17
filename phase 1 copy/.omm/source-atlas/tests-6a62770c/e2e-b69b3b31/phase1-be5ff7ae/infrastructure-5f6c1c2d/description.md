# `tests/e2e/phase1/infrastructure.py`

ملف Python: 443 سطراً. الوحدة: `tests.e2e.phase1.infrastructure`.

وصف المصدر الأصلي:

> Services, containers, observers and the API client used by the verification.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `DockerError` | ClassDef | 34 | — |
| `docker` | AsyncFunctionDef | 38 | — |
| `Container` | ClassDef | 54 | `__init__:57`, `stop:60`, `start:64`, `health:68`, `wait_healthy:72` |
| `free_port` | FunctionDef | 85 | — |
| `ServiceProcess` | ClassDef | 93 | `__init__:99`, `start:116`, `alive:137`, `exit_code:142`, `stop:146`, `kill:155`, `_close_log:163`, `log_records:169`, `count_actions:181`, `wait_for_log:185` |
| `TopicObserver` | ClassDef | 197 | `__init__:206`, `start:214`, `stop:243`, `_read:252`, `_published:268`, `_dead_letter:277` |
| `stored_counts` | AsyncFunctionDef | 294 | — |
| `stored_payload` | AsyncFunctionDef | 305 | — |
| `IngestClient` | ClassDef | 316 | `__init__:323`, `close:332`, `ready:336`, `send_one:343`, `send_batch:356`, `_send:372`, `_settle:416` |

## الاعتماديات المحلية المباشرة

- `packages/database/__init__.py`
- `packages/kafka/__init__.py`
- `tests/e2e/phase1/generator.py`
- `tests/e2e/phase1/ledger.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `contextlib` (السطر 4)
- `json` (السطر 5)
- `logging` (السطر 6)
- `os` (السطر 7)
- `socket` (السطر 8)
- `sys` (السطر 9)
- `time` (السطر 10)
- `collections.abc` (السطر 11)
- `pathlib` (السطر 12)
- `typing` (السطر 13)
- `uuid` (السطر 14)
- `httpx2` (السطر 16)
- `aiokafka` (السطر 17)
- `sqlalchemy` (السطر 18)
- `packages.database` (السطر 20)
- `packages.kafka` (السطر 21)
- `tests.e2e.phase1.generator` (السطر 22)
- `tests.e2e.phase1.ledger` (السطر 23)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `efd08321e53fecd7bd9d8a1f41faa8b83337c99781f030aaad81e54c05b6c2df`.
