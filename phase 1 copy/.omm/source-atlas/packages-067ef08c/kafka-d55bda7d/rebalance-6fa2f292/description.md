# `packages/kafka/rebalance.py`

ملف Python: 42 سطراً. الوحدة: `packages.kafka.rebalance`.

وصف المصدر الأصلي:

> Logging of consumer group rebalances.

## التعريفات

| التعريف | النوع | السطر | الطرق |
|---|---|---:|---|
| `RebalanceLogger` | ClassDef | 11 | `__init__:14`, `on_partitions_revoked:17`, `on_partitions_assigned:21`, `_log:25` |
| `partition_label` | FunctionDef | 36 | — |

## الاعتماديات المحلية المباشرة

لا توجد واردات محلية مباشرة محلولة.

## الواردات المصرح بها

- `logging` (السطر 3)
- `collections.abc` (السطر 4)
- `aiokafka.abc` (السطر 6)

التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.

SHA-256: `48ff725a5346c39fdeed5f226c801a2e989e4114a5914a55f0b2922e2dc165ed`.
