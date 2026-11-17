# `tests/unit/agent/test_tail.py`

ملف Python: 102 سطراً. الوحدة: `tests.unit.agent.test_tail`.

وصف المصدر الأصلي:

> Checkpointed line tailing across rotation, copytruncate and restarts (deep audit C-2).

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `_append` | FunctionDef | 11 | — |
| `_lines` | AsyncFunctionDef | 16 | — |
| `test_lines_written_before_a_rename_are_read_before_the_new_file` | AsyncFunctionDef | 22 | — |
| `test_copytruncate_refilled_past_the_old_offset_is_detected` | AsyncFunctionDef | 38 | — |
| `test_truncation_without_a_copy_restarts_from_the_beginning` | AsyncFunctionDef | 57 | — |
| `test_the_last_line_of_a_previous_file_is_read_once_it_is_quiet` | AsyncFunctionDef | 72 | — |
| `test_checkpoints_carry_the_fingerprint_and_older_ones_still_load` | AsyncFunctionDef | 92 | — |

## الاعتماديات المحلية المباشرة

- `apps/agent/collectors/tail.py`

## الواردات المصرح بها

- `os` (السطر 3)
- `shutil` (السطر 4)
- `time` (السطر 5)
- `pathlib` (السطر 6)
- `apps.agent.collectors.tail` (السطر 8)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `e4f32e2337c1fbaffd5499141739eded8214f49d95d9dd659eaea98f8ab762bd`.
