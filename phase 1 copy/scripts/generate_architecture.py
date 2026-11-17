"""Regenerate the reviewed Phase 1 perspectives and a static Python source atlas.

Only Python source and explicitly selected public configuration files are read.
No application modules are imported and no infrastructure is started.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
import subprocess
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "code-map"
DEFAULT_CLI = ROOT / ".tools/omm/node_modules/oh-my-mermaid/dist/cli.js"
TOOL_COMMIT = "38ccdb69298adec949177c92c88d6e3ddfb5bab7"
PALETTE = {
    "external": "fill:#585b70,stroke:#585b70,color:#cdd6f4",
    "concern": "fill:#f38ba8,stroke:#f38ba8,color:#1e1e2e",
    "entry": "fill:#89b4fa,stroke:#89b4fa,color:#1e1e2e",
    "store": "fill:#a6e3a1,stroke:#a6e3a1,color:#1e1e2e",
}
FIELDS: dict[tuple[str, str], str] = {}
SOURCES: dict[str, dict] = {}
RESOURCES: list[dict] = []


def field(path: str, name: str, text: str) -> None:
    FIELDS[path, name] = text.strip() + "\n"


def diagram(path: str, title: str, nodes: list[tuple], edges: list[tuple],
            description: str, concern: str = "") -> None:
    field(path, "description", f"# {title}\n\n{description}")
    lines = ["graph LR"]
    used = set()
    for item in nodes:
        key, label, source, detail, *style = item
        text = f"{label}\\n{source}".replace('"', "'")
        lines.append(f'    {key}["{text}"]')
        field(f"{path}/{key}", "description", f"# {label}\n\n{detail}\n\nالمصدر: `{source}`.")
        if style:
            used.add(style[0])
    for origin, target, label in edges:
        lines.append(f'    {origin} -->|"{label}"| {target}')
    for style in sorted(used):
        lines.append(f"    classDef {style} {PALETTE[style]}")
        keys = [n[0] for n in nodes if len(n) > 4 and n[4] == style]
        lines.append(f"    class {','.join(keys)} {style}")
    field(path, "diagram", "\n".join(lines))
    if concern:
        field(path, "concern", concern)


def reviewed_perspectives() -> None:
    diagram("overall-architecture", "البنية العامة للمرحلة الأولى", [
        ("sources", "مصادر القياس", "apps/agent/collectors/", "Windows Event Log وSyslog وPCAP وNetFlow/IPFIX وauditd/eBPF وسجلات التطبيقات.", "external"),
        ("agent", "Agent", "apps/agent/", "يبني هوية ثابتة ويشغّل المجمعات ويخزن الأحداث محلياً ويرسل دفعات بعد التسجيل.", "entry"),
        ("api", "Ingestion API", "apps/api/", "يتحقق من الرمز والجسم والمخطط وحدود العميل، ثم ينتظر إقرار Kafka قبل 202.", "entry"),
        ("raw-topics", "Kafka raw topics", "packages/kafka/topics.py", "system_logs وauth_events وnetwork_flows؛ لم تمر بعد بالتطبيع.", "store"),
        ("normalizer", "Normalizer", "apps/normalizer/", "يطبّع ويزيل التكرار ويسجل الوكلاء ويخزن وينشر ويعزل السجلات المرفوضة."),
        ("postgres", "PostgreSQL", "packages/database/", "مخطط adis: agents وsecurity_events وalembic_version فقط.", "store"),
        ("output-topics", "Normalized + DLQ", "packages/kafka/topics.py", "adis.security.events للخرج وadis.deadletter للسجلات التي فشلت مع سياق الفشل.", "store"),
        ("redis", "Redis / memory", "apps/api/rate_limit.py", "تحديد معدل الإدخال؛ backend اختياري مع بديل محلي عند تعذر Redis.", "external"),
        ("shared", "العقود والإعدادات", "packages/", "config وevents وkafka وdatabase وredis وobservability هي الحزم المشتركة."),
        ("monitoring", "Prometheus / Grafana", "infrastructure/", "جمع المقاييس وفحص الصحة والجاهزية ولوحات المتابعة.", "external"),
        ("verification", "الاختبارات والمختبر", "tests/", "اختبارات وحدة وتكامل وend-to-end، ومختبر حقيقي مستقل في infrastructure/lab/."),
    ], [
        ("sources", "agent", "جمع وتحويل إلى canonical events"),
        ("agent", "api", "HTTP bearer / event أو batch"),
        ("api", "raw-topics", "acks=all وتصنيف حسب category"),
        ("api", "redis", "ميزانية إدخال لكل عميل"),
        ("raw-topics", "normalizer", "KafkaBatchConsumer"),
        ("normalizer", "postgres", "معاملة وتفرّد event_id"),
        ("normalizer", "output-topics", "نشر الجديد أو dead-letter"),
        ("shared", "agent", "إعدادات وعقود وسياق"),
        ("shared", "api", "عقود ونقل ومراقبة"),
        ("shared", "normalizer", "نقل وتخزين ومراقبة"),
        ("api", "monitoring", "health / ready / metrics"),
        ("normalizer", "monitoring", "مستمع صحة ومقاييس مستقل"),
        ("verification", "api", "تحقق من الإدخال"),
        ("verification", "normalizer", "تحقق من التخزين والتسليم وإعادة التشغيل"),
    ], "خريطة تنفيذ النسخة المحلية الحالية. النطاق هو الجمع والاستقبال والتطبيع والتخزين. لا يوجد كاشف شذوذ أو تدريب نماذج ضمن هذه النسخة.")

    diagram("overall-architecture/agent", "مكونات Agent", [
        ("cli", "CLI", "apps/agent/__main__.py", "run وsimulate وstatus وinterfaces وgenerate؛ يحمّل الإعدادات ويتولى الإيقاف.", "entry"),
        ("runtime", "Agent / SpoolSink", "apps/agent/agent.py", "from_settings يجمع المكونات؛ يشرف على المجمعات ويوقفها ويجري final flush."),
        ("identity", "الهوية والتسجيل", "apps/agent/identity.py", "identity.py ينشئ هوية ثابتة وregistration.py يعلنها مباشرة قبل تصريف الطابور."),
        ("collectors", "Collectors", "apps/agent/collectors/", "تطبيقات Collector تستخدم EventSink لتخزين الأحداث ونقاط الاستئناف."),
        ("spool", "SQLite spool", "apps/agent/spool.py", "events وquarantine وcheckpoints وcounters وmeta؛ WAL وsynchronous=FULL.", "store"),
        ("crypto", "AES-GCM / key", "apps/agent/spool_crypto.py", "تشفير payload افتراضياً؛ DPAPI لحماية المفتاح على Windows، وحماية ملف المفتاح على الأنظمة الأخرى."),
        ("batcher", "Batcher / Backoff", "apps/agent/batcher.py", "يرسل بالحجم أو المؤقت؛ يحذف المقبول ويعزل الرفض الدائم ويعيد المحاولة عند الفشل."),
        ("http-client", "IngestApiClient", "apps/agent/client.py", "HTTP client يصنف الردود، ويحمل الرموز في headers، ويستخرج Retry-After."),
    ], [
        ("cli", "runtime", "تحميل الإعدادات والتشغيل"), ("runtime", "identity", "هوية وتسجيل عند البدء"),
        ("runtime", "collectors", "بناء وإشراف وإعادة تشغيل"), ("collectors", "spool", "SpoolSink.submit مع checkpoints"),
        ("crypto", "spool", "seal / open للحمولة"), ("runtime", "batcher", "بعد قبول التسجيل"),
        ("batcher", "spool", "peek / acknowledge / quarantine"), ("batcher", "http-client", "send_batch"),
        ("identity", "http-client", "send_event للتسجيل المباشر"),
    ], "تعمل المجمعات أثناء انتظار قبول التسجيل وتخزن بياناتها محلياً. امتلاء الطابور يوقف الجمع القابل للانتظار حتى تتوفر مساحة.")

    diagram("overall-architecture/agent/collectors", "عائلات المجمعات", [
        ("contract", "Collector / EventSink", "apps/agent/collectors/base.py", "واجهات الجمع وسياق هوية المصدر."),
        ("windows", "Windows events / auth", "apps/agent/collectors/windows_events.py", "windows_events.py يقرأ XML/bookmarks؛ windows_auth.py يحول سجلات Security ويشتق أحداث الجلسات."),
        ("logs", "Logfile / Syslog", "apps/agent/collectors/syslog.py", "syslog.py يستقبل UDP/TCP؛ logfile.py يقرأ ملفات السجل. هذه مسارات مختلفة وليست مفعلة جميعها افتراضياً."),
        ("network", "PCAP / live / NetFlow", "apps/agent/collectors/netflow.py", "pcap.py وlive_capture.py يستخدمان packets.py وflows.py؛ netflow.py يحول سجلات GoFlow2."),
        ("syscalls", "auditd / eBPF", "apps/agent/collectors/syscalls.py", "قراءة استدعاءات النظام وتجميعها في تسلسلات لكل عملية؛ قواعد الجمع في infrastructure/auditd وebpf."),
        ("sessions", "SessionTracker", "apps/agent/collectors/sessions.py", "جلسات وعدادات مشتقة من سجلات المصادقة؛ ليست خوارزمية كشف شذوذ."),
        ("tail", "LineTail", "apps/agent/collectors/tail.py", "قراءة مستأنفة مع التعامل مع تدوير الملفات وبصماتها."),
        ("simulation", "محاكاة تطوير", "apps/agent/collectors/simulation.py", "AuthEventSimulator وNetworkFlowSimulator؛ بيانات اصطناعية منفصلة عن المصادر الحقيقية."),
    ], [
        ("windows", "contract", "تنفيذ Collector"), ("logs", "contract", "تنفيذ Collector"),
        ("network", "contract", "تنفيذ Collector"), ("syscalls", "contract", "تنفيذ Collector"),
        ("simulation", "contract", "تنفيذ Collector"), ("windows", "sessions", "بدء وإنهاء جلسات"),
        ("logs", "sessions", "استخراج مصادقة Syslog"), ("logs", "tail", "قراءة logfile"),
        ("syscalls", "tail", "قراءة ملفات auditd وeBPF"), ("network", "tail", "قراءة GoFlow2 JSONL"),
    ], "تختار build_collectors المجمعات بحسب الإعدادات والمنصة. التفاصيل على مستوى كل ملف موجودة في source-atlas.")

    diagram("request-lifecycle", "دورة طلب الإدخال", [
        ("request", "POST event / batch", "apps/api/routes/events.py", "POST /api/v1/events أو /api/v1/events/batch.", "entry"),
        ("middleware", "سياق ومقاييس HTTP", "apps/api/app.py", "RequestContextMiddleware يحدد request_id/trace_id، وHttpMetricsMiddleware يقيس الطلبات."),
        ("authentication", "Bearer + binding", "apps/api/auth.py", "require_client يرفض الرمز غير المعروف بـ401؛ agent/host binding يفحص لاحقاً بعد تحليل الحدث."),
        ("body", "قراءة جسم محدود", "apps/api/dependencies.py", "415 لنوع غير JSON، 413 للحجم، 400 لـJSON غير صالح؛ فحص بنية batch وعدد العناصر."),
        ("limiter", "RateLimiter", "apps/api/rate_limit.py", "التكلفة بعدد الأحداث؛ 429 وRetry-After عند النفاد، Redis أو token bucket محلي."),
        ("validation", "Canonical + host/agent", "apps/api/routes/events.py", "parse_canonical_event ثم received_at من الخادم وفحص binding؛ الرفض 422."),
        ("publisher", "KafkaEventPublisher", "apps/api/publisher.py", "يصنع EventEnvelope وIngestContext وينشر حسب category؛ فشل الإقرار يعيد 503."),
        ("response", "202 / partial acceptance", "apps/api/schemas.py", "202 تعني قبول Kafka؛ batch يعيد فهارس المقبول والمرفوض، ولا يعني اكتمال التخزين النهائي."),
        ("errors", "ErrorResponse", "apps/api/errors.py", "أخطاء موحدة مع code وتفاصيل آمنة؛ لا تعرض قيم الأسرار."),
    ], [
        ("request", "middleware", "دخول ASGI"), ("middleware", "authentication", "FastAPI dependency"),
        ("authentication", "body", "عميل معروف"), ("body", "limiter", "جسم وبنية وحدود صالحة"),
        ("limiter", "validation", "ميزانية متاحة"), ("validation", "publisher", "إرسال الصالح وإزالة تكرار batch بالمعرف"),
        ("publisher", "response", "بعد إقرار النشر"), ("authentication", "errors", "401"),
        ("body", "errors", "400 / 413 / 415 / 422"), ("limiter", "errors", "429"),
        ("validation", "errors", "422 عند رفض الكل"), ("publisher", "errors", "503 مع Retry-After"),
    ], "ترتيب مسار التنفيذ مستمد من routes/events.py وdependencies.py. health وready وmetrics مسارات منفصلة لا تتطلب bearer.")

    diagram("data-flow", "تدفق البيانات والتسليم", [
        ("canonical", "CanonicalEvent v1", "packages/events/canonical/v1.py", "SystemEvent وAuthenticationEvent وNetworkFlowEvent وProcessEvent وSecurityEvent."),
        ("spool", "الطابور المحلي", "apps/agent/spool.py", "الأحداث ونقاط الاستئناف تكتب في معاملة SQLite واحدة.", "store"),
        ("api", "API acceptance", "apps/api/routes/events.py", "يحدد received_at ويعيد 202 بعد النشر، ثم يمكن للوكيل حذف الأحداث المقبولة."),
        ("envelope", "EventEnvelope + headers", "packages/events/envelope.py", "معرف ووقت ونوع ونسخة وأثر trace_id وحمولة؛ سياق ingest_client وhost_scope في Kafka headers."),
        ("raw", "system / auth / network", "packages/kafka/topics.py", "system_logs: system/process/security؛ auth_events: authentication؛ network_flows: network.", "store"),
        ("pipeline", "Normalize / deduplicate", "apps/normalizer/pipeline.py", "يفك الغلاف ويطبع ويقارن التكرار داخل الدفعة ومع المحتوى المخزن."),
        ("database", "DB unit of work", "apps/normalizer/store.py", "register_agents ثم INSERT ON CONFLICT ثم touch_agents؛ اعتماد المعاملة بعد publish.", "store"),
        ("normalized", "adis.security.events", "apps/normalizer/publisher.py", "نشر الأحداث الجديدة فقط بمفتاح host_id؛ قد يتكرر الخرج عند انهيار العملية قبل اعتماد DB.", "store"),
        ("deadletter", "adis.deadletter", "packages/kafka/dead_letter.py", "المدخل غير الصالح وتعارض نفس المعرف أو فشل دائم؛ يحتفظ بالبايتات الأصلية وheaders للفشل.", "store"),
        ("offsets", "اعتماد offsets", "packages/kafka/batch_consumer.py", "بعد رجوع pipeline بنجاح وتسوية dead letters؛ الفشل يترك الدفعة لإعادة التسليم."),
    ], [
        ("canonical", "spool", "serialize_canonical_event"), ("spool", "api", "دفعة HTTP"),
        ("api", "envelope", "to_envelope + IngestContext"), ("envelope", "raw", "telemetry_topic"),
        ("raw", "pipeline", "getmany مع commit يدوي"), ("pipeline", "database", "الجديد الصالح"),
        ("database", "normalized", "انتظار Kafka ACK قبل DB commit"),
        ("pipeline", "deadletter", "غير صالح أو conflicting duplicate أو دائم"),
        ("database", "offsets", "بعد إغلاق معاملة ناجحة"), ("deadletter", "offsets", "بعد إقرار DLQ أيضاً"),
    ], "التسليم إلى Kafka من نوع at-least-once؛ تفرّد event_id يمنع تكرار صفوف قاعدة البيانات. النشر واعتماد PostgreSQL ليسا معاملة موزعة ذرية.",
    "قد يحدث النشر ثم انهيار قبل DB commit، فتتكرر رسالة الخرج عند إعادة المحاولة. على أي مستهلك لاحق إزالة التكرار بـevent_id. لا تمثل هذه المخططات ضمان exactly-once لكل النظام.")

    diagram("data-flow/pipeline", "مراحل NormalizationPipeline", [
        ("decode", "فك الغلاف", "packages/kafka/serialization.py", "deserialize_envelope مع MessageContext وtrace headers."),
        ("normalize", "normalize_record", "apps/normalizer/normalization.py", "تطبيع الوقت والعناوين والمنافذ والبروتوكول وإضافة metadata.adis_ingestion؛ الأوقات المستقبلية تحفظ مع علامة."),
        ("dedupe", "تكرار داخل الدفعة", "apps/normalizer/pipeline.py", "_first_occurrences يقارن المحتوى متجاهلاً received_at وtrace_id وmetadata.adis_ingestion."),
        ("write", "تسجيل وتخزين", "apps/normalizer/store.py", "unit_of_work يحيط بالتسجيل والإدخال وفحص التعارض وتحديث last_seen."),
        ("publish", "نشر الجديد", "apps/normalizer/publisher.py", "KafkaNormalizedEventPublisher ينشر الصفوف التي أُدخلت حديثاً فقط."),
        ("dlq", "عزل الرفض", "packages/kafka/dead_letter.py", "غير صالح أو تعارض أو PersistenceError؛ انتظر الإقرار قبل تسوية الدفعة."),
        ("retry", "تصنيف وإعادة محاولة", "apps/normalizer/errors.py", "العطل العابر يعاد بلا حد مع backoff؛ غير العابر يعزل الدفعة إلى أحداث بمحاولات محدودة."),
        ("metrics", "نتيجة الدفعة", "apps/normalizer/metrics.py", "أعداد المنشور والمكرر والمتعارض وdead-letter والتوقيت والـlag."),
    ], [
        ("decode", "normalize", "غلاف صالح"), ("decode", "dlq", "فشل فك الغلاف"),
        ("normalize", "dedupe", "حدث canonical"), ("normalize", "dlq", "تحقق فاشل"),
        ("dedupe", "write", "أول نسخة لكل معرف"), ("dedupe", "dlq", "المعرف نفسه بمحتوى مختلف"),
        ("write", "publish", "inserted فقط داخل وحدة العمل"), ("write", "retry", "فشل حفظ أو نشر"),
        ("retry", "write", "إعادة محاولة أو تقسيم الدفعة"), ("retry", "dlq", "فشل دائم بعد المحاولات المحددة"),
        ("publish", "metrics", "بعد الاعتماد وتسوية الرفض"), ("dlq", "metrics", "بعد التسوية"),
    ], "ترتيب _write: register_agents → store_events_batch → find_payloads → touch_agents → publisher.publish → مغادرة unit_of_work واعتماد DB. التكرار المطابق لا ينشر مجدداً.")

    diagram("storage", "التخزين ونموذج البيانات", [
        ("sqlite", "SQLite spool", "apps/agent/spool.py", "أحداث منتظرة وعزل ونقاط استئناف وعدادات وبيانات تشفير؛ ليس PostgreSQL.", "store"),
        ("cipher", "PayloadCipher", "apps/agent/spool_crypto.py", "AES-256-GCM يحمي payload؛ checkpoints وcounters ليست حمولة مشفرة."),
        ("database", "Database / session", "packages/database/database.py", "محرك asyncpg وpool وsessions ومعاملات وصحة وإغلاق."),
        ("agents", "adis.agents", "packages/database/models/agents.py", "id PK، name، hostname، os_type، agent_version، status، first_seen، last_seen، created_at، updated_at.", "store"),
        ("events", "adis.security_events", "packages/database/models/security_events.py", "id PK؛ event_id UNIQUE؛ agent_id FK nullable؛ الوقت ومصدر الحدث وhost_id وشبكة؛ payload JSONB نسخة مرجعية.", "store"),
        ("migrations", "Alembic / SQL / RLS", "packages/database/migrations/", "23e849fe26bd لإنشاء الجداول ثم 5b8e2c4f1a93 لحماية alembic_version؛ نسخة DDL في database/schema-phase1.sql."),
        ("redis", "Redis transient", "packages/redis/client.py", "مفاتيح namespaced وexpiry وعداد rate limit. إعداد compose يعطل persistence.", "store"),
        ("kafka", "Kafka retention", "packages/kafka/topics.py", "خمسة topics مع إعداد partitions وreplication وretention؛ ليست جداول PostgreSQL.", "store"),
    ], [
        ("cipher", "sqlite", "seal / open"), ("database", "agents", "AgentRepository.upsert_registrations"),
        ("database", "events", "SecurityEventRepository"), ("events", "agents", "agent_id -> id / ON DELETE SET NULL"),
        ("migrations", "agents", "إنشاء وقيود وRLS"), ("migrations", "events", "إنشاء وفهارس وRLS"),
        ("kafka", "database", "Normalizer يخزن القياس المقبول"), ("redis", "kafka", "يضبط الإدخال قبل النشر عبر API"),
    ], "العلاقة هي وكيل واحد إلى أحداث كثيرة، والحدث قد يحمل agent_id فارغاً. payload هو السجل الكامل، والأعمدة الأخرى إسقاط للاستعلام والفهرسة. لا توجد نسخة بيانات PostgreSQL حية ضمن ملفات المشروع.")

    diagram("external-integrations", "التشغيل والتكاملات الخارجية", [
        ("services", "API + Normalizer", "docker-compose.yml", "profile app يبني صورة Python ويشغّل python -m apps.api وpython -m apps.normalizer."),
        ("agent", "Endpoint Agent", "apps/agent/__main__.py", "يعمل على المضيف أو في مختبر Linux؛ بعض المجمعات تتطلب منصة أو اعتماداً خارجياً مناسباً."),
        ("kafka", "Kafka KRaft", "docker-compose.yml", "apache/kafka:3.9.1 محلي بعقدة واحدة؛ topics تنشأ صراحة باستخدام scripts/kafka_create_topics.py.", "external"),
        ("postgres", "Supabase PostgreSQL", "packages/database/engine.py", "قاعدة التشغيل يحددها SUPABASE_DB_URL؛ compose العادي لا يشغّل قاعدة التشغيل، بل قواعد اختبار اختيارية.", "external"),
        ("redis", "Redis", "docker-compose.yml", "redis:7.4-alpine لحدود المعدل عند اختيار redis backend.", "external"),
        ("monitoring", "Prometheus + Grafana", "infrastructure/prometheus/prometheus.yml", "Prometheus يجمع API والـNormalizer، وGrafana يستخدم provisioning وadis-pipeline.json.", "external"),
        ("capture", "Scapy / GoFlow2 / OS", "apps/agent/collectors/", "Scapy لحزم الشبكة، pywin32 لـWindows، GoFlow2 لـNetFlow/IPFIX، auditd/bpftrace لمصادر Linux.", "external"),
        ("lab", "مختبر منفصل", "infrastructure/lab/compose.yaml", "Kafka وPostgres وAPI وNormalizer وAgent ومصادر PCAP/IPFIX/SSH/eBPF في مشروع adis-lab مستقل."),
    ], [
        ("agent", "services", "HTTP :8000 افتراضياً"), ("services", "kafka", "aiokafka / :29092 داخل compose"),
        ("services", "postgres", "SQLAlchemy asyncpg / TLS بحسب الإعدادات"),
        ("services", "redis", "backend اختياري"), ("monitoring", "services", "scrape /metrics :8000 و:9102"),
        ("capture", "agent", "مصادر جمع مفعلة بالإعدادات"), ("lab", "services", "نسخ خدمات ومعزولة عن بيئة التشغيل"),
        ("lab", "capture", "مصادر قياس حقيقية ضمن المختبر"),
    ], "هذه خريطة تعريفات التشغيل في الملفات، وليست نتيجة فحص خدمات حية. قيم الأسرار والعناوين الخاصة في .env غير مقروءة ولا مضمنة.")

    diagram("state-transitions", "حالات تسليم حدث من Agent", [
        ("collected", "حدث مجموع", "apps/agent/agent.py", "المجمع ينتج حدثاً canonical مع معرف ثابت عند الحاجة."),
        ("queued", "Queued", "apps/agent/spool.py", "خزن محلي دائم؛ امتلاء السعة يسبب انتظاراً وإيقاظ sender.", "store"),
        ("sending", "Sending", "apps/agent/batcher.py", "peek ثم send_batch؛ لا يحذف الحدث بمجرد المحاولة."),
        ("retrying", "Retrying", "apps/agent/backoff.py", "429 ينتظر Retry-After؛ 5xx والشبكة والرمز المرفوض تبقي الطابور مع backoff."),
        ("splitting", "Split batch", "apps/agent/batcher.py", "400 أو413 يخفض حجم الدفعة؛ الحدث المنفرد المرفوض يعزل."),
        ("acknowledged", "Acknowledged", "apps/agent/spool.py", "بعد إقرار API يحذف المقبول فقط؛ هذا قبول بالإدخال لا تأكيد تخزين PostgreSQL."),
        ("quarantined", "Quarantined", "apps/agent/spool.py", "422 ورفض الحدث الدائم ينقل إلى quarantine؛ تجاوز سعة العزل يسجل eviction.", "concern"),
        ("stopped", "Stopped / restart", "apps/agent/agent.py", "يلغى الجمع وتجرب final flush بمهلة؛ تبقى الأحداث غير المرسلة لبدء لاحق."),
    ], [
        ("collected", "queued", "append + checkpoints ذرياً"), ("queued", "sending", "حجم دفعة أو مؤقت وبعد التسجيل"),
        ("sending", "acknowledged", "مقبول كلياً أو جزئياً"), ("sending", "quarantined", "رفض دائم لكل حدث"),
        ("sending", "retrying", "عطل مؤقت أو429 أوإعداد خاطئ"), ("retrying", "sending", "انتهاء الانتظار"),
        ("sending", "splitting", "400 / 413"), ("splitting", "sending", "حجم أصغر"),
        ("splitting", "quarantined", "حدث منفرد مرفوض"), ("queued", "stopped", "إيقاف العملية"),
        ("stopped", "queued", "فتح SQLite بعد إعادة التشغيل"),
    ], "المخطط يصف حالة تسليم الحدث محلياً. قيم AgentStatus في قاعدة البيانات تعداد مستقل؛ لا توجد هنا خدمة دورية تغير active إلى inactive تلقائياً.")

    diagram("command-surface", "نقاط الدخول والأدوات", [
        ("agent-cli", "python -m apps.agent", "apps/agent/__main__.py", "run، simulate، status، interfaces، generate auth|flows؛ محاكاة التطوير مقيدة بالإعدادات.", "entry"),
        ("api-cli", "python -m apps.api", "apps/api/__main__.py", "تحميل ApiServiceSettings وتشغيل uvicorn.", "entry"),
        ("normalizer-cli", "python -m apps.normalizer", "apps/normalizer/__main__.py", "تحميل NormalizerServiceSettings وتسجيل الإشارات وتشغيل NormalizerService.", "entry"),
        ("topics-cli", "إنشاء topics", "scripts/kafka_create_topics.py", "ensure_topics ينشئ المواضيع الناقصة من topic_specs.", "entry"),
        ("schema-cli", "توليد JSON schema", "scripts/generate_event_schemas.py", "توليد مخطط canonical الملتزم في المستودع.", "entry"),
        ("lab-cli", "مختبر البيانات", "scripts/lab_phase1.py", "أوامر up وwindows-agent وscenario وreport وdown؛ الرجوع إلى --help قبل التشغيل.", "entry"),
        ("tests-cli", "pytest / e2e runner", "tests/e2e/phase1/__main__.py", "اختبارات الوحدة والتكامل والسيناريوهات المتكاملة؛ التكامل يتطلب الخدمات المعنية."),
        ("settings", "load_settings", "packages/config/loader.py", "Pydantic Settings مع تحقق من القيم المطلوبة ورسائل لا تعرض قيم الإعدادات."),
        ("makefile", "Make / Compose / Alembic", "Makefile", "أوامر التطوير والتنسيق والتحقق وقواعد البيانات والحاويات؛ هي تعريفات لا تشغيل تلقائي."),
    ], [
        ("agent-cli", "settings", "AgentServiceSettings"), ("api-cli", "settings", "ApiServiceSettings"),
        ("normalizer-cli", "settings", "NormalizerServiceSettings"), ("topics-cli", "settings", "Kafka settings"),
        ("makefile", "topics-cli", "kafka-topics"), ("makefile", "schema-cli", "تجديد العقود"),
        ("makefile", "tests-cli", "اختبارات"), ("lab-cli", "agent-cli", "تشغيل وكيل المختبر"),
    ], "نقاط الدخول موثقة من الشيفرة دون تنفيذ التطبيقات أو تشغيل المختبر.")


def slug(name: str) -> str:
    if name == "__init__":
        return "package-init"
    if name == "__main__":
        return "module-main"
    value = re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-")
    return value if value and value[0].isalpha() else "file-" + value


def scan() -> dict:
    modules = {}
    for base in ("apps", "packages", "scripts", "tests"):
        for path in sorted((ROOT / base).rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            relative = path.relative_to(ROOT).as_posix()
            data = path.read_bytes()
            tree = ast.parse(data.decode("utf-8-sig"), filename=relative)
            module = relative[:-3].replace("/", ".")
            if path.name == "__init__.py":
                module = module.removesuffix(".__init__")
            modules[module] = relative
            symbols = []
            for node in tree.body:
                if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods = [dict(name=n.name, line=n.lineno) for n in getattr(node, "body", [])
                               if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
                    symbols.append(dict(name=node.name, kind=type(node).__name__, line=node.lineno,
                                        doc=ast.get_docstring(node) or "", methods=methods))
            imports = []
            package = module if path.name == "__init__.py" else module.rpartition(".")[0]
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.extend(dict(module=n.name, names=[], line=node.lineno) for n in node.names)
                elif isinstance(node, ast.ImportFrom):
                    prefix = node.module or ""
                    if node.level:
                        parts = package.split(".")
                        prefix = ".".join(parts[:len(parts) - node.level + 1] + ([prefix] if prefix else []))
                    imports.append(dict(module=prefix, names=[n.name for n in node.names], line=node.lineno))
            SOURCES[relative] = dict(path=relative, module=module, lines=len(data.splitlines()),
                                     sha256=hashlib.sha256(data).hexdigest(),
                                     doc=ast.get_docstring(tree) or "", symbols=symbols, imports=imports)
    for source in SOURCES.values():
        local = set()
        for imp in source["imports"]:
            if imp["module"] in modules:
                local.add(modules[imp["module"]])
            for name in imp["names"]:
                candidate = imp["module"] + "." + name
                if candidate in modules:
                    local.add(modules[candidate])
        source["dependencies"] = sorted(local - {source["path"]})
    return modules


def source_description(source: dict) -> str:
    rel = source["path"]
    lines = [f"# `{rel}`", "", f"ملف Python: {source['lines']} سطراً. الوحدة: `{source['module']}`.",
             "", "وصف المصدر الأصلي:", "", "> " + (source["doc"].split("\n")[0] or "تهيئة حزمة أو ملف مساعد."), "",
             "## التعريفات", "", "| التعريف | النوع | السطر | الطرق |", "|---|---|---:|---|"]
    for sym in source["symbols"]:
        methods = ", ".join(f"`{m['name']}:{m['line']}`" for m in sym["methods"])
        lines.append(f"| `{sym['name']}` | {sym['kind']} | {sym['line']} | {methods or '—'} |")
    if not source["symbols"]:
        lines.append("| تهيئة أو تصدير ثوابت وعقود | module | 1 | — |")
    lines.extend(["", "## الاعتماديات المحلية المباشرة", ""])
    lines.extend(f"- `{dep}`" for dep in source["dependencies"])
    if not source["dependencies"]:
        lines.append("لا توجد واردات محلية مباشرة محلولة.")
    lines.extend(["", "## الواردات المصرح بها", ""])
    lines.extend(f"- `{imp['module']}` (السطر {imp['line']})" for imp in source["imports"])
    lines.extend(["", "التحليل ساكن: يشمل الواردات داخل الدوال وشروط TYPE_CHECKING؛ لا يثبت أن كل مسار ينفذ في وقت التشغيل.",
                  "", f"SHA-256: `{source['sha256']}`."])
    return "\n".join(lines)


def atlas() -> dict[str, str]:
    """Recursively group files; each visible node has its own description."""
    links = {}

    def group(omm_path: str, title: str, files: list[str], prefix: str) -> None:
        buckets: dict[str, list[str]] = {}
        for rel in files:
            remainder = rel[len(prefix):].lstrip("/")
            key = remainder.split("/")[0]
            buckets.setdefault(key, []).append(rel)
        # Keep large directories readable using explicit subgroups, not dropped nodes.
        if len(buckets) > 14:
            names = sorted(buckets)
            split = [names[i:i + 10] for i in range(0, len(names), 10)]
            sets = {f"part-{i+1}": [f for k in nameset for f in buckets[k]] for i, nameset in enumerate(split)}
            nodes = [(key, f"ملفات {i+1}", prefix or ".", "مجموعة عرض فقط؛ افتحها لاستعراض ملفاتها.") for i, key in enumerate(sets)]
            diagram(omm_path, title, nodes, [], "تجميع للعرض مع الاحتفاظ بكل الملفات. ترتيب الملفات أبجدي ولا يدل على ترتيب التنفيذ.")
            for key, members in sets.items():
                group(f"{omm_path}/{key}", title + " / " + key, members, prefix)
            return
        nodes = []
        owners = {}
        for key, members in sorted(buckets.items()):
            is_file = len(members) == 1 and members[0] == (prefix + "/" + key).lstrip("/")
            node_id = slug(key[:-3] if is_file else key)
            child = f"{omm_path}/{node_id}"
            nodes.append((node_id, key, members[0] if is_file else (prefix + "/" + key).lstrip("/") + "/",
                          "ملف مصدر مفهرس بالتعريفات والواردات." if is_file else f"حزمة أو مجلد يحتوي {len(members)} ملف Python."))
            for member in members:
                owners[member] = node_id
            if is_file:
                links[members[0]] = child
        edges = set()
        for rel in files:
            for dependency in SOURCES[rel]["dependencies"]:
                if dependency in owners and owners[dependency] != owners[rel]:
                    edges.add((owners[rel], owners[dependency], "import"))
        diagram(omm_path, title, nodes, sorted(edges),
                f"{len(files)} ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.")
        for key, members in sorted(buckets.items()):
            is_file = len(members) == 1 and members[0] == (prefix + "/" + key).lstrip("/")
            child = f"{omm_path}/{slug(key[:-3] if is_file else key)}"
            if is_file:
                field(child, "description", source_description(SOURCES[members[0]]))
            else:
                group(child, title + " / " + key, members, (prefix + "/" + key).lstrip("/"))

    group("source-atlas", "أطلس جميع ملفات Python", sorted(SOURCES), "")
    return links


def dependency_map() -> None:
    groups = ("apps/agent", "apps/api", "apps/normalizer", "packages/config", "packages/events",
              "packages/kafka", "packages/database", "packages/redis", "packages/observability", "scripts", "tests")
    nodes = []
    for name in groups:
        key = name.replace("/", "-")
        nodes.append((key, name, name + "/", "اعتماديات هذه المجموعة مستخرجة من AST. افتح source-atlas للتفاصيل على مستوى الملف."))
    def owner(rel: str) -> str | None:
        return next((g for g in groups if rel.startswith(g + "/")), None)
    counts = Counter()
    for rel, source in SOURCES.items():
        for dep in source["dependencies"]:
            a, b = owner(rel), owner(dep)
            if a and b and a != b:
                counts[a, b] += 1
    edges = [(a.replace("/", "-"), b.replace("/", "-"), f"{count} file imports")
             for (a, b), count in sorted(counts.items())]
    diagram("dependency-map", "اعتماديات الوحدات المستخرجة من الكود", nodes, edges,
            "السهم من المستورِد إلى الوحدة المستورَدة. العدد يحصي علاقات ملفات مصدر مميزة في التحليل الساكن، بما فيها واردات الاختبارات وشروط الأنواع. الملفات الجذرية __init__ قد لا تقع ضمن مجموعة خدمة.")


def scope_elements(links: dict[str, str]) -> dict[str, str]:
    """Avoid upstream viewer short-name collisions across perspectives/directories."""
    def scoped(path: str) -> str:
        parts = path.split("/")
        output = [parts[0]]
        for i, part in enumerate(parts[1:], 1):
            digest = hashlib.sha256("/".join(parts[:i + 1]).encode()).hexdigest()[:8]
            output.append(part[:24].rstrip("-") + "-" + digest)
        return "/".join(output)

    rewritten = {}
    physical = {path: scoped(path) for path, _ in FIELDS}
    if len(set(physical.values())) != len(physical):
        raise ValueError("Element id collision")
    for (path, name), content in FIELDS.items():
        if name == "diagram":
            children = {m.group(1): scoped(path + "/" + m.group(1)).split("/")[-1]
                        for m in re.finditer(r'^    ([a-z0-9-]+)\["', content, re.M)}
            lines = []
            for line in content.splitlines():
                node = re.match(r'^(    )([a-z0-9-]+)(\[".*)$', line)
                edge = re.match(r'^(    )([a-z0-9-]+)( -->\|".*"\| )([a-z0-9-]+)$', line)
                style = re.match(r'^(    class )([a-z0-9,-]+)( .*)$', line)
                if node:
                    line = node[1] + children[node[2]] + node[3]
                elif edge:
                    line = edge[1] + children[edge[2]] + edge[3] + children[edge[4]]
                elif style:
                    line = style[1] + ",".join(children[n] for n in style[2].split(",")) + style[3]
                lines.append(line)
            content = "\n".join(lines) + "\n"
        rewritten[physical[path], name] = content
    FIELDS.clear()
    FIELDS.update(rewritten)
    for item in RESOURCES:
        item["omm_path"] = physical[item["omm_path"]]
    return {rel: physical[path] for rel, path in links.items()}


def resource_atlas() -> None:
    selected = [ROOT / p for p in ("pyproject.toml", "docker-compose.yml", "Makefile", "alembic.ini", ".dockerignore", ".gitattributes", ".gitignore", ".env.example")]
    selected += sorted((ROOT / "infrastructure").rglob("*"))
    selected += sorted((ROOT / "database").rglob("*.sql"))
    selected += sorted((ROOT / "packages/events/canonical/schemas").glob("*.json"))
    selected += sorted((ROOT / "packages/database/migrations").glob("*.mako"))
    selected += [p for p in (ROOT / "scripts").iterdir() if p.suffix in (".ps1", ".mjs")]
    kinds = {".sql": "مخطط SQL وقيود وفهارس وصلاحيات", ".yaml": "تعريف إعدادات أو تشغيل",
             ".yml": "تعريف إعدادات أو تشغيل", ".json": "إعدادات لوحة أو خدمة",
             ".sh": "سكربت تشغيل مصدر المختبر", ".ps1": "مشغل العارض المحلي على Windows",
             ".mjs": "التحقق من سلامة المخططات والفهرس", ".bt": "برنامج bpftrace لتصدير القياس",
             ".rules": "قواعد auditd للجمع", ".conf": "إعداد خدمة ضمن المختبر"}
    for p in selected:
        if not p.is_file():
            continue
        data = p.read_bytes()
        RESOURCES.append(dict(path=p.relative_to(ROOT).as_posix(), sha256=hashlib.sha256(data).hexdigest(),
                              lines=len(data.splitlines()), role=kinds.get(p.suffix, "تعريف بناء أو إعداد أداة أو حاوية")))

    def group(path: str, files: list[dict], depth: int = 0) -> None:
        buckets = {}
        for item in files:
            key = item["path"].split("/")[depth]
            buckets.setdefault(key, []).append(item)
        nodes = []
        for key, members in sorted(buckets.items()):
            leaf = len(members) == 1 and len(members[0]["path"].split("/")) == depth + 1
            node_id = slug(key)
            detail = members[0]["role"] if leaf else f"مجلد موارد يضم {len(members)} ملفاً؛ أسهم الاستيراد لا تستنتج من هذه الملفات."
            nodes.append((node_id, key, members[0]["path"] if leaf else "/".join(members[0]["path"].split("/")[:depth + 1]) + "/", detail))
        diagram(path, "موارد البنية والتشغيل", nodes, [], "خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.")
        for key, members in sorted(buckets.items()):
            child = path + "/" + slug(key)
            leaf = len(members) == 1 and len(members[0]["path"].split("/")) == depth + 1
            if leaf:
                item = members[0]
                item["omm_path"] = child
                field(child, "description", f"# `{item['path']}`\n\n{item['role']}.\n\n{item['lines']} سطراً. SHA-256: `{item['sha256']}`.\n\nتم فهرسة المسار والبصمة؛ راجع المصدر لتفاصيل الإعدادات. لا يمثل ذلك تشغيل الملف أو الخدمة.")
            else:
                group(child, members, depth + 1)
    group("resource-atlas", RESOURCES)


def export(links: dict, cli: Path) -> dict:
    OUT.mkdir(parents=True, exist_ok=True)
    when = datetime.now(UTC).isoformat()
    diagrams = [(path, content) for (path, name), content in FIELDS.items() if name == "diagram"]
    inventory = dict(generated_at=when, scope="ADIS Phase 1 local workspace", analysis="static AST imports; not a runtime call graph",
                     tool=dict(repository="https://github.com/oh-my-mermaid/oh-my-mermaid", version="0.2.0", commit=TOOL_COMMIT),
                     resources=RESOURCES,
                     files=[{**source, "omm_path": links[rel]} for rel, source in sorted(SOURCES.items())])
    (OUT / "source-inventory.json").write_text(json.dumps(inventory, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    count = 0
    for (path, name), content in FIELDS.items():
        target = ROOT / ".omm" / path / ("diagram.mmd" if name == "diagram" else name + ".md")
        if target.exists() and target.read_text(encoding="utf-8") == content:
            continue
        # One CLI invocation per field; UTF-8 stdin avoids Windows quoting/encoding issues.
        subprocess.run(["node", str(cli), "write", path, name, "-"], cwd=ROOT,
                       input=content.encode("utf-8"), check=True, capture_output=True)
        count += 1
    index = ["# مخطط كود ADIS — المرحلة الأولى", "",
             "تم إنشاء المخططات باستخدام [oh-my-mermaid](https://github.com/oh-my-mermaid/oh-my-mermaid) من النسخة المحلية لهذا المشروع.", "",
             f"يغطي الأطلس **{len(SOURCES)} ملف Python** و**{len(RESOURCES)} ملف بنية وتشغيل**، مع **{len(diagrams)} مخططاً** قابلاً للتوسّع. تاريخ التوليد UTC: `{when}`.", "",
             "## العرض التفاعلي", "", "من مجلد المشروع:", "", "```powershell", ".\\scripts\\view-architecture.ps1", "```", "",
             "ثم افتح http://localhost:3035. اختر المنظور ثم اضغط مجموعة لتوسيعها أو عقدة لقراءة وصفها. إذا كان المنفذ مشغولاً يختار omm المنفذ التالي ويطبعه في الطرفية.", "",
             "الأداة مثبّتة محلياً في `.tools/omm` من حزمة مبنية من المستودع المحدد؛ المجلد مستبعد من Git. عند غيابها يستخدم السكربت npm exec للإصدار 0.2.0. عارض Mermaid يستعين بمكتبات CDN ويحتاج اتصالاً عند أول تحميل.", "",
             "## المناظير", "", "| المنظور | المحتوى |", "|---|---|"]
    titles = dict((path, text.splitlines()[0].removeprefix("# ")) for (path, name), text in FIELDS.items() if name == "description" and "/" not in path)
    for path, title in sorted(titles.items()):
        index.append(f"| [{path}](../../.omm/{path}/description.md) | {title} |")
    index += ["", "## حدود ودقة الخريطة", "",
              "- البنية ومسارات الطلب والتسليم راجعت من الملفات الفعلية؛ لا تعتمد على تقارير تاريخية قد تذكر خدمات مراحل لاحقة.",
              "- أطلس الملفات والواردات والتعريفات مولد من AST دون استيراد التطبيقات. يشمل ملفات التهيئة والاختبارات والمساعدات والترحيلات.",
              "- الواردات قد تقع في دالة أو شرط منصة أو TYPE_CHECKING؛ السهم لا يعني أن المسار ينفذ دائماً. الاستدعاءات الديناميكية وانعكاس الأنواع ليست محلولة.",
              "- مخططات المجلدات تعرض علاقات الأشقاء؛ الواردات العابرة للمجلدات متاحة كاملة في وصف الملف وJSON وخريطة الاعتماديات المجمعة.",
              "- المخططات التحليلية ليست فحصاً لخدمات حية. 202 يعني قبول الإدخال، والتسليم إلى Kafka at-least-once؛ النشر وDB commit ليسا معاملة موزعة ذرية.",
              "- لا يقرأ التوليد `.env` أو `.adis-lab` أو أي سجلات وبيانات تشغيل. لا توجد خوارزميات كشف أو تدريب في هذه النسخة.", "",
              "## إعادة التوليد", "", "```powershell", "python scripts/generate_architecture.py", "```", "",
              "يتطلب Python 3.12 وNode والأداة المحلية. يمكن تمرير `--omm-cli` لمسار dist/cli.js آخر متوافق. لا يعيد كتابة الحقول المتطابقة. المناظير المعمارية في reviewed_perspectives تحتاج مراجعة بشرية عند تغيير سلوك النظام؛ الأطلس والواردات والتعدادات تستخرج تلقائياً.", "",
              "للتحقق: ثبّت أدوات الفحص بـ `npm install --prefix .tools/diagram-validation mermaid@11 jsdom@24 --ignore-scripts` ثم نفّذ `node scripts/verify_architecture.mjs`. يشمل الفحص كل المخططات المتداخلة، وليس المناظير العليا فقط. تحذيرات omm من نوع node-count إرشادية؛ محلله الخفيف قد يحسب بعض تسميات الأسهم كعقد إضافية، لذلك يفحص السكربت صياغة Mermaid بشكل مستقل ويعد العقد المعلنة فعلياً.", "",
              "للمشاركة دون العارض: [كل المخططات في Markdown](DIAGRAMS_AR.md). قائمة الملفات والتعريفات والواردات والبصمات وموارد التشغيل في [source-inventory.json](source-inventory.json).", "",
              "## فهرس ملفات Python", "", "| الملف | سطور | تعريفات علوية | وصف داخل omm |", "|---|---:|---:|---|"]
    for rel, source in sorted(SOURCES.items()):
        index.append(f"| [{rel}](../../{rel}) | {source['lines']} | {len(source['symbols'])} | [تفاصيل](../../.omm/{links[rel]}/description.md) |")
    index += ["", "## فهرس موارد التشغيل والعقود", "", "| الملف | الدور | التفاصيل |", "|---|---|---|"]
    for resource in sorted(RESOURCES, key=lambda item: item["path"]):
        index.append(f"| [{resource['path']}](../../{resource['path']}) | {resource['role']} | [تفاصيل](../../.omm/{resource['omm_path']}/description.md) |")
    (OUT / "README_AR.md").write_text("\n".join(index) + "\n", encoding="utf-8")
    book = ["# مخططات ADIS Phase 1", "", "ابدأ بالبنية العامة ثم افتح منظور الملف المطلوب. كل سهم import يمثل اعتماداً ساكناً، وبقية الأسهم موصوفة بوظيفتها.", ""]
    for path, content in sorted(diagrams, key=lambda item: (item[0] != "overall-architecture", item[0])):
        book += [f"## {path}", "", FIELDS[path, "description"], "```mermaid", content.strip(), "```", ""]
    (OUT / "DIAGRAMS_AR.md").write_text("\n".join(book), encoding="utf-8")
    summary = dict(python_files=len(SOURCES), resource_files=len(RESOURCES), diagrams=len(diagrams), perspectives=len(titles),
                   elements=len({path for path, _ in FIELDS}), fields=len(FIELDS), changed_fields=count,
                   import_edges=sum(len(s["dependencies"]) for s in SOURCES.values()),
                   symbols=sum(len(s["symbols"]) for s in SOURCES.values()),
                   class_methods=sum(len(y["methods"]) for s in SOURCES.values() for y in s["symbols"]))
    (OUT / "generation-summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--omm-cli", type=Path, default=DEFAULT_CLI)
    args = parser.parse_args()
    cli = args.omm_cli.resolve()
    if not cli.is_file():
        parser.error("omm CLI missing: install oh-my-mermaid in .tools/omm or supply --omm-cli")
    scan()
    reviewed_perspectives()
    links = atlas()
    dependency_map()
    resource_atlas()
    for path in sorted({path for path, _ in FIELDS if "/" not in path}):
        field(path, "context", "النطاق: النسخة المحلية ADIS Phase 1 في apps وpackages وscripts وtests؛ المرجع النهائي هو المصدر الحالي. الأطلس يحفظ المسارات وأرقام التعريفات وبصمات SHA-256.")
        field(path, "constraint", "الجمع والاستقبال والتطبيع والتخزين فقط. لا تضف خدمات كشف أو تعلم أو جداول مراحل لاحقة. لا تمثل أسهم import ضماناً لتنفيذ المسار في وقت التشغيل.")
        if (path, "concern") not in FIELDS:
            field(path, "concern", "هذا تحليل ساكن؛ تفاصيل الاعتماديات الديناميكية وحالة الخدمات الحية تحتاج تحققاً مستقلاً عند الحاجة.")
        field(path, "todo", "عند تغير المصدر: أعد التوليد وراجع المناظير المعمارية وقارن المسارات وسلوك إعادة المحاولة والضمانات.")
        field(path, "note", f"أداة العرض: oh-my-mermaid 0.2.0؛ مصدر البناء {TOOL_COMMIT}. اللغة العربية؛ المعرفات kebab-case بالإنجليزية. لا توجد عملية push أو مشاركة سحابية في هذا التوليد.")
    links = scope_elements(links)
    subprocess.run(["node", str(cli), "config", "language", "Arabic"], cwd=ROOT, check=True, capture_output=True)
    print(json.dumps(export(links, cli), indent=2))


if __name__ == "__main__":
    main()
