# `packages/kafka/dead_letter.py`

ملف Python: 192 سطراً. الوحدة: `packages.kafka.dead_letter`.

وصف المصدر الأصلي:

> Dead-letter handling.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `DeadLetterHeader` | ClassDef | 25 | — |
| `FailedRecord` | ClassDef | 42 | `topic:46`, `partition:51`, `offset:56`, `timestamp_ms:61`, `key:66`, `headers:71` |
| `DeadLetterRecord` | ClassDef | 77 | `headers:93`, `from_message:112` |
| `DeadLetterPublisher` | ClassDef | 140 | `__init__:143`, `publish:152` |
| `_without_dead_letter_headers` | FunctionDef | 188 | — |

## الاعتماديات المحلية المباشرة

- `packages/kafka/producer.py`
- `packages/kafka/topics.py`

## الواردات المصرح بها

- `dataclasses` (السطر 14)
- `datetime` (السطر 15)
- `enum` (السطر 16)
- `typing` (السطر 17)
- `packages.kafka.producer` (السطر 19)
- `packages.kafka.topics` (السطر 20)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `1a38b3a468c6b98b889062256c03bbee475aba7f24ae01e36c4d2c55cbda8a99`.
