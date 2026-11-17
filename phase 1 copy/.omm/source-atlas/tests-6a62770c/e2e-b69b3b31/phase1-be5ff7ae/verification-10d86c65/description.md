# `tests/e2e/phase1/verification.py`

ملف Python: 841 سطراً. الوحدة: `tests.e2e.phase1.verification`.

وصف المصدر الأصلي:

> Orchestration of the Phase 1 verification: services, scenarios and checks.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `VerificationConfig` | ClassDef | 64 | — |
| `VerificationRun` | ClassDef | 93 | `passed:110` |
| `AgentRows` | ClassDef | 116 | — |
| `Verification` | ClassDef | 125 | `__init__:128`, `execute:168`, `_prepare:196`, `_migrate:210`, `_drain_backlog:235`, `_teardown:248`, `single:259`, `batch:278`, `invalid:296`, `duplicate:364`, `agent:416`, `database_outage:490`, `kafka_outage:530`, `_global_checks:588`, `_check_delivered:624`, `_append_lines:642`, `_agent_row:648`, `_wait_for_agent_row:656`, `_agent_lines:669`, `_wait_for_agent_lines:681`, `_wait_until_ready:698`, `_begin:705`, `_end:710`, `_settle:714`, `_wait:732`, `_wait_async:739`, `_refresh_stored:746`, `_duplicate_event_ids:749`, `_publications:757`, `_last_published:760`, `_dead_lettered:768`, `_normalizer_log_summary:774`, `_describe_environment:785`, `_environment:797`, `_api_environment:804`, `_agent_environment:817`, `_normalizer_environment:834` |

## الاعتماديات المحلية المباشرة

- `apps/agent/identity.py`
- `packages/config/__init__.py`
- `packages/database/__init__.py`
- `packages/kafka/__init__.py`
- `tests/e2e/phase1/generator.py`
- `tests/e2e/phase1/infrastructure.py`
- `tests/e2e/phase1/ledger.py`

## الواردات المصرح بها

- `asyncio` (السطر 3)
- `contextlib` (السطر 4)
- `logging` (السطر 5)
- `os` (السطر 6)
- `platform` (السطر 7)
- `secrets` (السطر 8)
- `sys` (السطر 9)
- `time` (السطر 10)
- `collections.abc` (السطر 11)
- `dataclasses` (السطر 12)
- `datetime` (السطر 13)
- `pathlib` (السطر 14)
- `typing` (السطر 15)
- `uuid` (السطر 16)
- `pydantic` (السطر 18)
- `sqlalchemy` (السطر 19)
- `apps.agent.identity` (السطر 21)
- `packages.config` (السطر 22)
- `packages.database` (السطر 23)
- `packages.kafka` (السطر 24)
- `tests.e2e.phase1.generator` (السطر 25)
- `tests.e2e.phase1.infrastructure` (السطر 31)
- `tests.e2e.phase1.ledger` (السطر 40)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `552ae8bc877627d887162eca54b8d472a82ead919e95ff4e6e039b8237ecd733`.
