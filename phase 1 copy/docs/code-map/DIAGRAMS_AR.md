# مخططات ADIS Phase 1

ابدأ بالبنية العامة ثم افتح منظور الملف المطلوب. كل سهم import يمثل اعتماداً ساكناً، وبقية الأسهم موصوفة بوظيفتها.

## overall-architecture

# البنية العامة للمرحلة الأولى

خريطة تنفيذ النسخة المحلية الحالية. النطاق هو الجمع والاستقبال والتطبيع والتخزين. لا يوجد كاشف شذوذ أو تدريب نماذج ضمن هذه النسخة.

```mermaid
graph LR
    sources-bdf4f19c["مصادر القياس\napps/agent/collectors/"]
    agent-3f192796["Agent\napps/agent/"]
    api-e1ef15e8["Ingestion API\napps/api/"]
    raw-topics-ffe2862c["Kafka raw topics\npackages/kafka/topics.py"]
    normalizer-b492939c["Normalizer\napps/normalizer/"]
    postgres-2bc49286["PostgreSQL\npackages/database/"]
    output-topics-2e233c1b["Normalized + DLQ\npackages/kafka/topics.py"]
    redis-a7c49ef4["Redis / memory\napps/api/rate_limit.py"]
    shared-91f2b8b1["العقود والإعدادات\npackages/"]
    monitoring-23041390["Prometheus / Grafana\ninfrastructure/"]
    verification-b856ecd4["الاختبارات والمختبر\ntests/"]
    sources-bdf4f19c -->|"جمع وتحويل إلى canonical events"| agent-3f192796
    agent-3f192796 -->|"HTTP bearer / event أو batch"| api-e1ef15e8
    api-e1ef15e8 -->|"acks=all وتصنيف حسب category"| raw-topics-ffe2862c
    api-e1ef15e8 -->|"ميزانية إدخال لكل عميل"| redis-a7c49ef4
    raw-topics-ffe2862c -->|"KafkaBatchConsumer"| normalizer-b492939c
    normalizer-b492939c -->|"معاملة وتفرّد event_id"| postgres-2bc49286
    normalizer-b492939c -->|"نشر الجديد أو dead-letter"| output-topics-2e233c1b
    shared-91f2b8b1 -->|"إعدادات وعقود وسياق"| agent-3f192796
    shared-91f2b8b1 -->|"عقود ونقل ومراقبة"| api-e1ef15e8
    shared-91f2b8b1 -->|"نقل وتخزين ومراقبة"| normalizer-b492939c
    api-e1ef15e8 -->|"health / ready / metrics"| monitoring-23041390
    normalizer-b492939c -->|"مستمع صحة ومقاييس مستقل"| monitoring-23041390
    verification-b856ecd4 -->|"تحقق من الإدخال"| api-e1ef15e8
    verification-b856ecd4 -->|"تحقق من التخزين والتسليم وإعادة التشغيل"| normalizer-b492939c
    classDef entry fill:#89b4fa,stroke:#89b4fa,color:#1e1e2e
    class agent-3f192796,api-e1ef15e8 entry
    classDef external fill:#585b70,stroke:#585b70,color:#cdd6f4
    class sources-bdf4f19c,redis-a7c49ef4,monitoring-23041390 external
    classDef store fill:#a6e3a1,stroke:#a6e3a1,color:#1e1e2e
    class raw-topics-ffe2862c,postgres-2bc49286,output-topics-2e233c1b store
```

## command-surface

# نقاط الدخول والأدوات

نقاط الدخول موثقة من الشيفرة دون تنفيذ التطبيقات أو تشغيل المختبر.

```mermaid
graph LR
    agent-cli-874dd64e["python -m apps.agent\napps/agent/__main__.py"]
    api-cli-5d9573a5["python -m apps.api\napps/api/__main__.py"]
    normalizer-cli-95fc0407["python -m apps.normalizer\napps/normalizer/__main__.py"]
    topics-cli-184ff3f8["إنشاء topics\nscripts/kafka_create_topics.py"]
    schema-cli-57b15ff5["توليد JSON schema\nscripts/generate_event_schemas.py"]
    lab-cli-6388200c["مختبر البيانات\nscripts/lab_phase1.py"]
    tests-cli-551be0de["pytest / e2e runner\ntests/e2e/phase1/__main__.py"]
    settings-752a47c0["load_settings\npackages/config/loader.py"]
    makefile-b8effe08["Make / Compose / Alembic\nMakefile"]
    agent-cli-874dd64e -->|"AgentServiceSettings"| settings-752a47c0
    api-cli-5d9573a5 -->|"ApiServiceSettings"| settings-752a47c0
    normalizer-cli-95fc0407 -->|"NormalizerServiceSettings"| settings-752a47c0
    topics-cli-184ff3f8 -->|"Kafka settings"| settings-752a47c0
    makefile-b8effe08 -->|"kafka-topics"| topics-cli-184ff3f8
    makefile-b8effe08 -->|"تجديد العقود"| schema-cli-57b15ff5
    makefile-b8effe08 -->|"اختبارات"| tests-cli-551be0de
    lab-cli-6388200c -->|"تشغيل وكيل المختبر"| agent-cli-874dd64e
    classDef entry fill:#89b4fa,stroke:#89b4fa,color:#1e1e2e
    class agent-cli-874dd64e,api-cli-5d9573a5,normalizer-cli-95fc0407,topics-cli-184ff3f8,schema-cli-57b15ff5,lab-cli-6388200c entry
```

## data-flow

# تدفق البيانات والتسليم

التسليم إلى Kafka من نوع at-least-once؛ تفرّد event_id يمنع تكرار صفوف قاعدة البيانات. النشر واعتماد PostgreSQL ليسا معاملة موزعة ذرية.

```mermaid
graph LR
    canonical-f0a4f8e1["CanonicalEvent v1\npackages/events/canonical/v1.py"]
    spool-05d4948c["الطابور المحلي\napps/agent/spool.py"]
    api-74c8b09d["API acceptance\napps/api/routes/events.py"]
    envelope-653f3d51["EventEnvelope + headers\npackages/events/envelope.py"]
    raw-6041b437["system / auth / network\npackages/kafka/topics.py"]
    pipeline-da9b8b9e["Normalize / deduplicate\napps/normalizer/pipeline.py"]
    database-97c700f0["DB unit of work\napps/normalizer/store.py"]
    normalized-32a18668["adis.security.events\napps/normalizer/publisher.py"]
    deadletter-6e65741b["adis.deadletter\npackages/kafka/dead_letter.py"]
    offsets-9ef3950f["اعتماد offsets\npackages/kafka/batch_consumer.py"]
    canonical-f0a4f8e1 -->|"serialize_canonical_event"| spool-05d4948c
    spool-05d4948c -->|"دفعة HTTP"| api-74c8b09d
    api-74c8b09d -->|"to_envelope + IngestContext"| envelope-653f3d51
    envelope-653f3d51 -->|"telemetry_topic"| raw-6041b437
    raw-6041b437 -->|"getmany مع commit يدوي"| pipeline-da9b8b9e
    pipeline-da9b8b9e -->|"الجديد الصالح"| database-97c700f0
    database-97c700f0 -->|"انتظار Kafka ACK قبل DB commit"| normalized-32a18668
    pipeline-da9b8b9e -->|"غير صالح أو conflicting duplicate أو دائم"| deadletter-6e65741b
    database-97c700f0 -->|"بعد إغلاق معاملة ناجحة"| offsets-9ef3950f
    deadletter-6e65741b -->|"بعد إقرار DLQ أيضاً"| offsets-9ef3950f
    classDef store fill:#a6e3a1,stroke:#a6e3a1,color:#1e1e2e
    class spool-05d4948c,raw-6041b437,database-97c700f0,normalized-32a18668,deadletter-6e65741b store
```

## data-flow/pipeline-da9b8b9e

# مراحل NormalizationPipeline

ترتيب _write: register_agents → store_events_batch → find_payloads → touch_agents → publisher.publish → مغادرة unit_of_work واعتماد DB. التكرار المطابق لا ينشر مجدداً.

```mermaid
graph LR
    decode-6fac6459["فك الغلاف\npackages/kafka/serialization.py"]
    normalize-83f94d55["normalize_record\napps/normalizer/normalization.py"]
    dedupe-8a08aad1["تكرار داخل الدفعة\napps/normalizer/pipeline.py"]
    write-24b569e9["تسجيل وتخزين\napps/normalizer/store.py"]
    publish-fdae1450["نشر الجديد\napps/normalizer/publisher.py"]
    dlq-13afe1f6["عزل الرفض\npackages/kafka/dead_letter.py"]
    retry-9b99ccb4["تصنيف وإعادة محاولة\napps/normalizer/errors.py"]
    metrics-80f52539["نتيجة الدفعة\napps/normalizer/metrics.py"]
    decode-6fac6459 -->|"غلاف صالح"| normalize-83f94d55
    decode-6fac6459 -->|"فشل فك الغلاف"| dlq-13afe1f6
    normalize-83f94d55 -->|"حدث canonical"| dedupe-8a08aad1
    normalize-83f94d55 -->|"تحقق فاشل"| dlq-13afe1f6
    dedupe-8a08aad1 -->|"أول نسخة لكل معرف"| write-24b569e9
    dedupe-8a08aad1 -->|"المعرف نفسه بمحتوى مختلف"| dlq-13afe1f6
    write-24b569e9 -->|"inserted فقط داخل وحدة العمل"| publish-fdae1450
    write-24b569e9 -->|"فشل حفظ أو نشر"| retry-9b99ccb4
    retry-9b99ccb4 -->|"إعادة محاولة أو تقسيم الدفعة"| write-24b569e9
    retry-9b99ccb4 -->|"فشل دائم بعد المحاولات المحددة"| dlq-13afe1f6
    publish-fdae1450 -->|"بعد الاعتماد وتسوية الرفض"| metrics-80f52539
    dlq-13afe1f6 -->|"بعد التسوية"| metrics-80f52539
```

## dependency-map

# اعتماديات الوحدات المستخرجة من الكود

السهم من المستورِد إلى الوحدة المستورَدة. العدد يحصي علاقات ملفات مصدر مميزة في التحليل الساكن، بما فيها واردات الاختبارات وشروط الأنواع. الملفات الجذرية __init__ قد لا تقع ضمن مجموعة خدمة.

```mermaid
graph LR
    apps-agent-bc77ec5d["apps/agent\napps/agent/"]
    apps-api-ca63224b["apps/api\napps/api/"]
    apps-normalizer-6b807d3f["apps/normalizer\napps/normalizer/"]
    packages-config-61c0bd4c["packages/config\npackages/config/"]
    packages-events-4887c7fe["packages/events\npackages/events/"]
    packages-kafka-0d3d97c5["packages/kafka\npackages/kafka/"]
    packages-database-33b1589b["packages/database\npackages/database/"]
    packages-redis-1600ca5a["packages/redis\npackages/redis/"]
    packages-observability-1a14e264["packages/observability\npackages/observability/"]
    scripts-1746d33c["scripts\nscripts/"]
    tests-940cc84a["tests\ntests/"]
    apps-agent-bc77ec5d -->|"3 file imports"| packages-config-61c0bd4c
    apps-agent-bc77ec5d -->|"17 file imports"| packages-events-4887c7fe
    apps-agent-bc77ec5d -->|"5 file imports"| packages-observability-1a14e264
    apps-api-ca63224b -->|"4 file imports"| packages-config-61c0bd4c
    apps-api-ca63224b -->|"5 file imports"| packages-events-4887c7fe
    apps-api-ca63224b -->|"2 file imports"| packages-kafka-0d3d97c5
    apps-api-ca63224b -->|"7 file imports"| packages-observability-1a14e264
    apps-api-ca63224b -->|"4 file imports"| packages-redis-1600ca5a
    apps-normalizer-6b807d3f -->|"2 file imports"| packages-config-61c0bd4c
    apps-normalizer-6b807d3f -->|"6 file imports"| packages-database-33b1589b
    apps-normalizer-6b807d3f -->|"7 file imports"| packages-events-4887c7fe
    apps-normalizer-6b807d3f -->|"8 file imports"| packages-kafka-0d3d97c5
    apps-normalizer-6b807d3f -->|"6 file imports"| packages-observability-1a14e264
    packages-database-33b1589b -->|"3 file imports"| packages-config-61c0bd4c
    packages-database-33b1589b -->|"2 file imports"| packages-events-4887c7fe
    packages-events-4887c7fe -->|"3 file imports"| packages-observability-1a14e264
    packages-kafka-0d3d97c5 -->|"7 file imports"| packages-config-61c0bd4c
    packages-kafka-0d3d97c5 -->|"4 file imports"| packages-events-4887c7fe
    packages-kafka-0d3d97c5 -->|"2 file imports"| packages-observability-1a14e264
    packages-observability-1a14e264 -->|"1 file imports"| packages-config-61c0bd4c
    packages-redis-1600ca5a -->|"1 file imports"| packages-config-61c0bd4c
    scripts-1746d33c -->|"1 file imports"| packages-config-61c0bd4c
    scripts-1746d33c -->|"1 file imports"| packages-events-4887c7fe
    scripts-1746d33c -->|"1 file imports"| packages-kafka-0d3d97c5
    tests-940cc84a -->|"46 file imports"| apps-agent-bc77ec5d
    tests-940cc84a -->|"26 file imports"| apps-api-ca63224b
    tests-940cc84a -->|"23 file imports"| apps-normalizer-6b807d3f
    tests-940cc84a -->|"30 file imports"| packages-config-61c0bd4c
    tests-940cc84a -->|"33 file imports"| packages-database-33b1589b
    tests-940cc84a -->|"46 file imports"| packages-events-4887c7fe
    tests-940cc84a -->|"34 file imports"| packages-kafka-0d3d97c5
    tests-940cc84a -->|"13 file imports"| packages-observability-1a14e264
    tests-940cc84a -->|"4 file imports"| packages-redis-1600ca5a
```

## external-integrations

# التشغيل والتكاملات الخارجية

هذه خريطة تعريفات التشغيل في الملفات، وليست نتيجة فحص خدمات حية. قيم الأسرار والعناوين الخاصة في .env غير مقروءة ولا مضمنة.

```mermaid
graph LR
    services-56493f4d["API + Normalizer\ndocker-compose.yml"]
    agent-1a2e1bc4["Endpoint Agent\napps/agent/__main__.py"]
    kafka-c0743e7d["Kafka KRaft\ndocker-compose.yml"]
    postgres-c42f98da["Supabase PostgreSQL\npackages/database/engine.py"]
    redis-e9f45b19["Redis\ndocker-compose.yml"]
    monitoring-578bf642["Prometheus + Grafana\ninfrastructure/prometheus/prometheus.yml"]
    capture-bf89ee4d["Scapy / GoFlow2 / OS\napps/agent/collectors/"]
    lab-7a08ab2f["مختبر منفصل\ninfrastructure/lab/compose.yaml"]
    agent-1a2e1bc4 -->|"HTTP :8000 افتراضياً"| services-56493f4d
    services-56493f4d -->|"aiokafka / :29092 داخل compose"| kafka-c0743e7d
    services-56493f4d -->|"SQLAlchemy asyncpg / TLS بحسب الإعدادات"| postgres-c42f98da
    services-56493f4d -->|"backend اختياري"| redis-e9f45b19
    monitoring-578bf642 -->|"scrape /metrics :8000 و:9102"| services-56493f4d
    capture-bf89ee4d -->|"مصادر جمع مفعلة بالإعدادات"| agent-1a2e1bc4
    lab-7a08ab2f -->|"نسخ خدمات ومعزولة عن بيئة التشغيل"| services-56493f4d
    lab-7a08ab2f -->|"مصادر قياس حقيقية ضمن المختبر"| capture-bf89ee4d
    classDef external fill:#585b70,stroke:#585b70,color:#cdd6f4
    class kafka-c0743e7d,postgres-c42f98da,redis-e9f45b19,monitoring-578bf642,capture-bf89ee4d external
```

## overall-architecture/agent-3f192796

# مكونات Agent

تعمل المجمعات أثناء انتظار قبول التسجيل وتخزن بياناتها محلياً. امتلاء الطابور يوقف الجمع القابل للانتظار حتى تتوفر مساحة.

```mermaid
graph LR
    cli-0b99ed86["CLI\napps/agent/__main__.py"]
    runtime-ef027b9f["Agent / SpoolSink\napps/agent/agent.py"]
    identity-c9d02bb5["الهوية والتسجيل\napps/agent/identity.py"]
    collectors-f7d3850f["Collectors\napps/agent/collectors/"]
    spool-fd98898e["SQLite spool\napps/agent/spool.py"]
    crypto-727125d3["AES-GCM / key\napps/agent/spool_crypto.py"]
    batcher-6d24867b["Batcher / Backoff\napps/agent/batcher.py"]
    http-client-f9d9e9af["IngestApiClient\napps/agent/client.py"]
    cli-0b99ed86 -->|"تحميل الإعدادات والتشغيل"| runtime-ef027b9f
    runtime-ef027b9f -->|"هوية وتسجيل عند البدء"| identity-c9d02bb5
    runtime-ef027b9f -->|"بناء وإشراف وإعادة تشغيل"| collectors-f7d3850f
    collectors-f7d3850f -->|"SpoolSink.submit مع checkpoints"| spool-fd98898e
    crypto-727125d3 -->|"seal / open للحمولة"| spool-fd98898e
    runtime-ef027b9f -->|"بعد قبول التسجيل"| batcher-6d24867b
    batcher-6d24867b -->|"peek / acknowledge / quarantine"| spool-fd98898e
    batcher-6d24867b -->|"send_batch"| http-client-f9d9e9af
    identity-c9d02bb5 -->|"send_event للتسجيل المباشر"| http-client-f9d9e9af
    classDef entry fill:#89b4fa,stroke:#89b4fa,color:#1e1e2e
    class cli-0b99ed86 entry
    classDef store fill:#a6e3a1,stroke:#a6e3a1,color:#1e1e2e
    class spool-fd98898e store
```

## overall-architecture/agent-3f192796/collectors-f7d3850f

# عائلات المجمعات

تختار build_collectors المجمعات بحسب الإعدادات والمنصة. التفاصيل على مستوى كل ملف موجودة في source-atlas.

```mermaid
graph LR
    contract-cc24fcfa["Collector / EventSink\napps/agent/collectors/base.py"]
    windows-2a03b5c6["Windows events / auth\napps/agent/collectors/windows_events.py"]
    logs-0d610574["Logfile / Syslog\napps/agent/collectors/syslog.py"]
    network-d73cc66a["PCAP / live / NetFlow\napps/agent/collectors/netflow.py"]
    syscalls-da25bd6c["auditd / eBPF\napps/agent/collectors/syscalls.py"]
    sessions-d3c4e3c1["SessionTracker\napps/agent/collectors/sessions.py"]
    tail-af218e0d["LineTail\napps/agent/collectors/tail.py"]
    simulation-3d2b89d7["محاكاة تطوير\napps/agent/collectors/simulation.py"]
    windows-2a03b5c6 -->|"تنفيذ Collector"| contract-cc24fcfa
    logs-0d610574 -->|"تنفيذ Collector"| contract-cc24fcfa
    network-d73cc66a -->|"تنفيذ Collector"| contract-cc24fcfa
    syscalls-da25bd6c -->|"تنفيذ Collector"| contract-cc24fcfa
    simulation-3d2b89d7 -->|"تنفيذ Collector"| contract-cc24fcfa
    windows-2a03b5c6 -->|"بدء وإنهاء جلسات"| sessions-d3c4e3c1
    logs-0d610574 -->|"استخراج مصادقة Syslog"| sessions-d3c4e3c1
    logs-0d610574 -->|"قراءة logfile"| tail-af218e0d
    syscalls-da25bd6c -->|"قراءة ملفات auditd وeBPF"| tail-af218e0d
    network-d73cc66a -->|"قراءة GoFlow2 JSONL"| tail-af218e0d
```

## request-lifecycle

# دورة طلب الإدخال

ترتيب مسار التنفيذ مستمد من routes/events.py وdependencies.py. health وready وmetrics مسارات منفصلة لا تتطلب bearer.

```mermaid
graph LR
    request-6affaa3c["POST event / batch\napps/api/routes/events.py"]
    middleware-c36c826f["سياق ومقاييس HTTP\napps/api/app.py"]
    authentication-1db6fcb4["Bearer + binding\napps/api/auth.py"]
    body-87d9ab3e["قراءة جسم محدود\napps/api/dependencies.py"]
    limiter-f88c5ecc["RateLimiter\napps/api/rate_limit.py"]
    validation-709d05c6["Canonical + host/agent\napps/api/routes/events.py"]
    publisher-982c7c56["KafkaEventPublisher\napps/api/publisher.py"]
    response-812a13f1["202 / partial acceptance\napps/api/schemas.py"]
    errors-df957a95["ErrorResponse\napps/api/errors.py"]
    request-6affaa3c -->|"دخول ASGI"| middleware-c36c826f
    middleware-c36c826f -->|"FastAPI dependency"| authentication-1db6fcb4
    authentication-1db6fcb4 -->|"عميل معروف"| body-87d9ab3e
    body-87d9ab3e -->|"جسم وبنية وحدود صالحة"| limiter-f88c5ecc
    limiter-f88c5ecc -->|"ميزانية متاحة"| validation-709d05c6
    validation-709d05c6 -->|"إرسال الصالح وإزالة تكرار batch بالمعرف"| publisher-982c7c56
    publisher-982c7c56 -->|"بعد إقرار النشر"| response-812a13f1
    authentication-1db6fcb4 -->|"401"| errors-df957a95
    body-87d9ab3e -->|"400 / 413 / 415 / 422"| errors-df957a95
    limiter-f88c5ecc -->|"429"| errors-df957a95
    validation-709d05c6 -->|"422 عند رفض الكل"| errors-df957a95
    publisher-982c7c56 -->|"503 مع Retry-After"| errors-df957a95
    classDef entry fill:#89b4fa,stroke:#89b4fa,color:#1e1e2e
    class request-6affaa3c entry
```

## resource-atlas

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    dockerignore-a1f652e5[".dockerignore\n.dockerignore"]
    env-example-02976946[".env.example\n.env.example"]
    gitattributes-de6023f3[".gitattributes\n.gitattributes"]
    gitignore-ee93fa7b[".gitignore\n.gitignore"]
    makefile-ccab1800["Makefile\nMakefile"]
    alembic-ini-e1d53fee["alembic.ini\nalembic.ini"]
    database-eb10a308["database\ndatabase/"]
    docker-compose-yml-34273f16["docker-compose.yml\ndocker-compose.yml"]
    infrastructure-7fde840c["infrastructure\ninfrastructure/"]
    packages-3bd51173["packages\npackages/"]
    pyproject-toml-402ecdac["pyproject.toml\npyproject.toml"]
    scripts-ada86876["scripts\nscripts/"]
```

## resource-atlas/database-eb10a308

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    schema-phase1-sql-8dfd5e2e["schema-phase1.sql\ndatabase/schema-phase1.sql"]
```

## resource-atlas/infrastructure-7fde840c

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    auditd-d93e62cb["auditd\ninfrastructure/auditd/"]
    docker-61ce72ae["docker\ninfrastructure/docker/"]
    ebpf-dde7606e["ebpf\ninfrastructure/ebpf/"]
    goflow2-d6c33535["goflow2\ninfrastructure/goflow2/"]
    grafana-34e45d0c["grafana\ninfrastructure/grafana/"]
    kafka-6517170d["kafka\ninfrastructure/kafka/"]
    lab-b845cc81["lab\ninfrastructure/lab/"]
    prometheus-798f64fc["prometheus\ninfrastructure/prometheus/"]
```

## resource-atlas/infrastructure-7fde840c/auditd-d93e62cb

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    adis-rules-92538b41["adis.rules\ninfrastructure/auditd/adis.rules"]
```

## resource-atlas/infrastructure-7fde840c/docker-61ce72ae

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    gitkeep-0d11db72[".gitkeep\ninfrastructure/docker/.gitkeep"]
    dockerfile-025b93e2["Dockerfile\ninfrastructure/docker/Dockerfile"]
```

## resource-atlas/infrastructure-7fde840c/ebpf-dde7606e

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    adis-syscalls-bt-15079569["adis-syscalls.bt\ninfrastructure/ebpf/adis-syscalls.bt"]
```

## resource-atlas/infrastructure-7fde840c/goflow2-d6c33535

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    adis-mapping-yaml-49262fd1["adis-mapping.yaml\ninfrastructure/goflow2/adis-mapping.yaml"]
```

## resource-atlas/infrastructure-7fde840c/grafana-34e45d0c

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    provisioning-0a2f3976["provisioning\ninfrastructure/grafana/provisioning/"]
```

## resource-atlas/infrastructure-7fde840c/grafana-34e45d0c/provisioning-0a2f3976

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    dashboards-b556bbcf["dashboards\ninfrastructure/grafana/provisioning/dashboards/"]
    datasources-04b8de3f["datasources\ninfrastructure/grafana/provisioning/datasources/"]
```

## resource-atlas/infrastructure-7fde840c/grafana-34e45d0c/provisioning-0a2f3976/dashboards-b556bbcf

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    adis-yml-c61bbf8c["adis.yml\ninfrastructure/grafana/provisioning/dashboards/adis.yml"]
    json-c3d44390["json\ninfrastructure/grafana/provisioning/dashboards/json/"]
```

## resource-atlas/infrastructure-7fde840c/grafana-34e45d0c/provisioning-0a2f3976/dashboards-b556bbcf/json-c3d44390

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    adis-pipeline-json-fdb6dacc["adis-pipeline.json\ninfrastructure/grafana/provisioning/dashboards/json/adis-pipeline.json"]
```

## resource-atlas/infrastructure-7fde840c/grafana-34e45d0c/provisioning-0a2f3976/datasources-04b8de3f

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    prometheus-yml-feb13d5f["prometheus.yml\ninfrastructure/grafana/provisioning/datasources/prometheus.yml"]
```

## resource-atlas/infrastructure-7fde840c/kafka-6517170d

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    gitkeep-d13876a2[".gitkeep\ninfrastructure/kafka/.gitkeep"]
```

## resource-atlas/infrastructure-7fde840c/lab-b845cc81

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    compose-yaml-4daed40e["compose.yaml\ninfrastructure/lab/compose.yaml"]
    ebpf-dockerfile-e65c2e94["ebpf.Dockerfile\ninfrastructure/lab/ebpf.Dockerfile"]
    scripts-1a0e19cd["scripts\ninfrastructure/lab/scripts/"]
    sshd-541e4c2e["sshd\ninfrastructure/lab/sshd/"]
    sshd-dockerfile-c2bfa2a5["sshd.Dockerfile\ninfrastructure/lab/sshd.Dockerfile"]
    tools-dockerfile-3deb65af["tools.Dockerfile\ninfrastructure/lab/tools.Dockerfile"]
```

## resource-atlas/infrastructure-7fde840c/lab-b845cc81/scripts-1a0e19cd

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    ssh-client-sh-058689a6["ssh-client.sh\ninfrastructure/lab/scripts/ssh-client.sh"]
    web-client-sh-fd15e041["web-client.sh\ninfrastructure/lab/scripts/web-client.sh"]
```

## resource-atlas/infrastructure-7fde840c/lab-b845cc81/sshd-541e4c2e

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    adis-lab-conf-11b85f58["adis-lab.conf\ninfrastructure/lab/sshd/adis-lab.conf"]
    entrypoint-sh-67cdf16e["entrypoint.sh\ninfrastructure/lab/sshd/entrypoint.sh"]
    forward-conf-95ff0d26["forward.conf\ninfrastructure/lab/sshd/forward.conf"]
```

## resource-atlas/infrastructure-7fde840c/prometheus-798f64fc

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    prometheus-yml-8211b167["prometheus.yml\ninfrastructure/prometheus/prometheus.yml"]
```

## resource-atlas/packages-3bd51173

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    database-fbf18393["database\npackages/database/"]
    events-2bcd8f9b["events\npackages/events/"]
```

## resource-atlas/packages-3bd51173/database-fbf18393

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    migrations-e9a8c9de["migrations\npackages/database/migrations/"]
```

## resource-atlas/packages-3bd51173/database-fbf18393/migrations-e9a8c9de

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    script-py-mako-3955ddc1["script.py.mako\npackages/database/migrations/script.py.mako"]
```

## resource-atlas/packages-3bd51173/events-2bcd8f9b

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    canonical-ae2eee94["canonical\npackages/events/canonical/"]
```

## resource-atlas/packages-3bd51173/events-2bcd8f9b/canonical-ae2eee94

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    schemas-4baa448e["schemas\npackages/events/canonical/schemas/"]
```

## resource-atlas/packages-3bd51173/events-2bcd8f9b/canonical-ae2eee94/schemas-4baa448e

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    canonical-event-1-0-sche-e5179de5["canonical-event-1.0.schema.json\npackages/events/canonical/schemas/canonical-event-1.0.schema.json"]
```

## resource-atlas/scripts-ada86876

# موارد البنية والتشغيل

خريطة ملفات البناء والتشغيل وSQL وقواعد الجمع. التجميع يمثل الاحتواء فقط، وليس اعتماديات تنفيذ آلية.

```mermaid
graph LR
    verify-architecture-mjs-989e0f54["verify_architecture.mjs\nscripts/verify_architecture.mjs"]
    view-architecture-ps1-3fd392de["view-architecture.ps1\nscripts/view-architecture.ps1"]
```

## source-atlas

# أطلس جميع ملفات Python

212 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    apps-2e22f74c["apps\napps/"]
    packages-067ef08c["packages\npackages/"]
    scripts-4590d965["scripts\nscripts/"]
    tests-6a62770c["tests\ntests/"]
    apps-2e22f74c -->|"import"| packages-067ef08c
    scripts-4590d965 -->|"import"| packages-067ef08c
    tests-6a62770c -->|"import"| apps-2e22f74c
    tests-6a62770c -->|"import"| packages-067ef08c
```

## source-atlas/apps-2e22f74c

# أطلس جميع ملفات Python / apps

53 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-73bc9938["__init__.py\napps/__init__.py"]
    agent-a9744724["agent\napps/agent/"]
    api-19055a76["api\napps/api/"]
    normalizer-ddfffb32["normalizer\napps/normalizer/"]
```

## source-atlas/apps-2e22f74c/agent-a9744724

# أطلس جميع ملفات Python / apps / agent

26 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-fb7f607a["__init__.py\napps/agent/__init__.py"]
    module-main-c6e8bf74["__main__.py\napps/agent/__main__.py"]
    agent-e2f8c3ff["agent.py\napps/agent/agent.py"]
    backoff-57b9a88f["backoff.py\napps/agent/backoff.py"]
    batcher-d1e72e20["batcher.py\napps/agent/batcher.py"]
    client-d47c5291["client.py\napps/agent/client.py"]
    collectors-a8ebb2e6["collectors\napps/agent/collectors/"]
    identity-472d20f3["identity.py\napps/agent/identity.py"]
    registration-65b783e5["registration.py\napps/agent/registration.py"]
    settings-98303aad["settings.py\napps/agent/settings.py"]
    spool-cc7a4426["spool.py\napps/agent/spool.py"]
    spool-crypto-95d18c8f["spool_crypto.py\napps/agent/spool_crypto.py"]
    agent-e2f8c3ff -->|"import"| backoff-57b9a88f
    agent-e2f8c3ff -->|"import"| batcher-d1e72e20
    agent-e2f8c3ff -->|"import"| client-d47c5291
    agent-e2f8c3ff -->|"import"| collectors-a8ebb2e6
    agent-e2f8c3ff -->|"import"| identity-472d20f3
    agent-e2f8c3ff -->|"import"| registration-65b783e5
    agent-e2f8c3ff -->|"import"| settings-98303aad
    agent-e2f8c3ff -->|"import"| spool-cc7a4426
    agent-e2f8c3ff -->|"import"| spool-crypto-95d18c8f
    batcher-d1e72e20 -->|"import"| backoff-57b9a88f
    batcher-d1e72e20 -->|"import"| client-d47c5291
    batcher-d1e72e20 -->|"import"| spool-cc7a4426
    collectors-a8ebb2e6 -->|"import"| identity-472d20f3
    identity-472d20f3 -->|"import"| settings-98303aad
    module-main-c6e8bf74 -->|"import"| agent-e2f8c3ff
    module-main-c6e8bf74 -->|"import"| collectors-a8ebb2e6
    module-main-c6e8bf74 -->|"import"| identity-472d20f3
    module-main-c6e8bf74 -->|"import"| registration-65b783e5
    module-main-c6e8bf74 -->|"import"| settings-98303aad
    module-main-c6e8bf74 -->|"import"| spool-cc7a4426
    module-main-c6e8bf74 -->|"import"| spool-crypto-95d18c8f
    registration-65b783e5 -->|"import"| backoff-57b9a88f
    registration-65b783e5 -->|"import"| client-d47c5291
    registration-65b783e5 -->|"import"| identity-472d20f3
    registration-65b783e5 -->|"import"| spool-cc7a4426
    spool-cc7a4426 -->|"import"| spool-crypto-95d18c8f
```

## source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6

# أطلس جميع ملفات Python / apps / agent / collectors

تجميع للعرض مع الاحتفاظ بكل الملفات. ترتيب الملفات أبجدي ولا يدل على ترتيب التنفيذ.

```mermaid
graph LR
    part-1-f7f041bb["ملفات 1\napps/agent/collectors"]
    part-2-08c299a9["ملفات 2\napps/agent/collectors"]
```

## source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb

# أطلس جميع ملفات Python / apps / agent / collectors / part-1

10 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-8c3361ff["__init__.py\napps/agent/collectors/__init__.py"]
    base-27574eaa["base.py\napps/agent/collectors/base.py"]
    flows-a2075897["flows.py\napps/agent/collectors/flows.py"]
    live-capture-a94422d1["live_capture.py\napps/agent/collectors/live_capture.py"]
    logfile-14ce70ae["logfile.py\napps/agent/collectors/logfile.py"]
    netflow-57286a44["netflow.py\napps/agent/collectors/netflow.py"]
    packets-5d18dc13["packets.py\napps/agent/collectors/packets.py"]
    pcap-fac7f9fc["pcap.py\napps/agent/collectors/pcap.py"]
    sessions-4737dcfe["sessions.py\napps/agent/collectors/sessions.py"]
    simulation-c46ccebc["simulation.py\napps/agent/collectors/simulation.py"]
    flows-a2075897 -->|"import"| base-27574eaa
    flows-a2075897 -->|"import"| packets-5d18dc13
    live-capture-a94422d1 -->|"import"| base-27574eaa
    live-capture-a94422d1 -->|"import"| flows-a2075897
    live-capture-a94422d1 -->|"import"| packets-5d18dc13
    logfile-14ce70ae -->|"import"| base-27574eaa
    netflow-57286a44 -->|"import"| base-27574eaa
    netflow-57286a44 -->|"import"| flows-a2075897
    package-init-8c3361ff -->|"import"| base-27574eaa
    package-init-8c3361ff -->|"import"| live-capture-a94422d1
    package-init-8c3361ff -->|"import"| logfile-14ce70ae
    package-init-8c3361ff -->|"import"| netflow-57286a44
    package-init-8c3361ff -->|"import"| pcap-fac7f9fc
    package-init-8c3361ff -->|"import"| simulation-c46ccebc
    pcap-fac7f9fc -->|"import"| base-27574eaa
    pcap-fac7f9fc -->|"import"| flows-a2075897
    pcap-fac7f9fc -->|"import"| packets-5d18dc13
    simulation-c46ccebc -->|"import"| base-27574eaa
```

## source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-2-08c299a9

# أطلس جميع ملفات Python / apps / agent / collectors / part-2

5 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    syscalls-0bb69ec1["syscalls.py\napps/agent/collectors/syscalls.py"]
    syslog-a3f53217["syslog.py\napps/agent/collectors/syslog.py"]
    tail-f53a8d59["tail.py\napps/agent/collectors/tail.py"]
    windows-auth-730da24c["windows_auth.py\napps/agent/collectors/windows_auth.py"]
    windows-events-d52f421a["windows_events.py\napps/agent/collectors/windows_events.py"]
    syscalls-0bb69ec1 -->|"import"| tail-f53a8d59
    windows-auth-730da24c -->|"import"| windows-events-d52f421a
```

## source-atlas/apps-2e22f74c/api-19055a76

# أطلس جميع ملفات Python / apps / api

16 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-296bdda3["__init__.py\napps/api/__init__.py"]
    module-main-b53287ba["__main__.py\napps/api/__main__.py"]
    app-d3e7ce67["app.py\napps/api/app.py"]
    auth-2189316b["auth.py\napps/api/auth.py"]
    dependencies-4d25bc1e["dependencies.py\napps/api/dependencies.py"]
    errors-18cf07b5["errors.py\napps/api/errors.py"]
    metrics-510ffb67["metrics.py\napps/api/metrics.py"]
    publisher-31b77290["publisher.py\napps/api/publisher.py"]
    rate-limit-856e335f["rate_limit.py\napps/api/rate_limit.py"]
    routes-d6b9d192["routes\napps/api/routes/"]
    schemas-00458bd4["schemas.py\napps/api/schemas.py"]
    services-8051e7c9["services.py\napps/api/services.py"]
    settings-d36ff470["settings.py\napps/api/settings.py"]
    app-d3e7ce67 -->|"import"| auth-2189316b
    app-d3e7ce67 -->|"import"| errors-18cf07b5
    app-d3e7ce67 -->|"import"| metrics-510ffb67
    app-d3e7ce67 -->|"import"| publisher-31b77290
    app-d3e7ce67 -->|"import"| rate-limit-856e335f
    app-d3e7ce67 -->|"import"| routes-d6b9d192
    app-d3e7ce67 -->|"import"| services-8051e7c9
    app-d3e7ce67 -->|"import"| settings-d36ff470
    dependencies-4d25bc1e -->|"import"| auth-2189316b
    dependencies-4d25bc1e -->|"import"| errors-18cf07b5
    dependencies-4d25bc1e -->|"import"| services-8051e7c9
    module-main-b53287ba -->|"import"| app-d3e7ce67
    module-main-b53287ba -->|"import"| settings-d36ff470
    publisher-31b77290 -->|"import"| settings-d36ff470
    routes-d6b9d192 -->|"import"| auth-2189316b
    routes-d6b9d192 -->|"import"| dependencies-4d25bc1e
    routes-d6b9d192 -->|"import"| errors-18cf07b5
    routes-d6b9d192 -->|"import"| publisher-31b77290
    routes-d6b9d192 -->|"import"| schemas-00458bd4
    routes-d6b9d192 -->|"import"| services-8051e7c9
    schemas-00458bd4 -->|"import"| errors-18cf07b5
    services-8051e7c9 -->|"import"| auth-2189316b
    services-8051e7c9 -->|"import"| metrics-510ffb67
    services-8051e7c9 -->|"import"| publisher-31b77290
    services-8051e7c9 -->|"import"| rate-limit-856e335f
    services-8051e7c9 -->|"import"| settings-d36ff470
```

## source-atlas/apps-2e22f74c/api-19055a76/routes-d6b9d192

# أطلس جميع ملفات Python / apps / api / routes

4 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-a236b59d["__init__.py\napps/api/routes/__init__.py"]
    events-87e9e496["events.py\napps/api/routes/events.py"]
    health-4b8504a1["health.py\napps/api/routes/health.py"]
    metrics-3aee4aa5["metrics.py\napps/api/routes/metrics.py"]
```

## source-atlas/apps-2e22f74c/normalizer-ddfffb32

# أطلس جميع ملفات Python / apps / normalizer

10 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-4c7bba38["__init__.py\napps/normalizer/__init__.py"]
    module-main-f415ba7b["__main__.py\napps/normalizer/__main__.py"]
    errors-b1d69832["errors.py\napps/normalizer/errors.py"]
    metrics-25a47636["metrics.py\napps/normalizer/metrics.py"]
    normalization-2357dde9["normalization.py\napps/normalizer/normalization.py"]
    pipeline-9912a7de["pipeline.py\napps/normalizer/pipeline.py"]
    publisher-f8ca5ce4["publisher.py\napps/normalizer/publisher.py"]
    service-a74e299c["service.py\napps/normalizer/service.py"]
    settings-132e1e61["settings.py\napps/normalizer/settings.py"]
    store-ad766e8f["store.py\napps/normalizer/store.py"]
    module-main-f415ba7b -->|"import"| service-a74e299c
    module-main-f415ba7b -->|"import"| settings-132e1e61
    normalization-2357dde9 -->|"import"| errors-b1d69832
    pipeline-9912a7de -->|"import"| errors-b1d69832
    pipeline-9912a7de -->|"import"| metrics-25a47636
    pipeline-9912a7de -->|"import"| normalization-2357dde9
    pipeline-9912a7de -->|"import"| publisher-f8ca5ce4
    pipeline-9912a7de -->|"import"| store-ad766e8f
    publisher-f8ca5ce4 -->|"import"| normalization-2357dde9
    service-a74e299c -->|"import"| metrics-25a47636
    service-a74e299c -->|"import"| pipeline-9912a7de
    service-a74e299c -->|"import"| publisher-f8ca5ce4
    service-a74e299c -->|"import"| settings-132e1e61
    service-a74e299c -->|"import"| store-ad766e8f
```

## source-atlas/packages-067ef08c

# أطلس جميع ملفات Python / packages

52 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-344274a4["__init__.py\npackages/__init__.py"]
    config-5d44b7c3["config\npackages/config/"]
    database-befcb6d6["database\npackages/database/"]
    events-0cd81619["events\npackages/events/"]
    kafka-d55bda7d["kafka\npackages/kafka/"]
    observability-91365313["observability\npackages/observability/"]
    redis-05a10ae7["redis\npackages/redis/"]
    database-befcb6d6 -->|"import"| config-5d44b7c3
    database-befcb6d6 -->|"import"| events-0cd81619
    events-0cd81619 -->|"import"| observability-91365313
    kafka-d55bda7d -->|"import"| config-5d44b7c3
    kafka-d55bda7d -->|"import"| events-0cd81619
    kafka-d55bda7d -->|"import"| observability-91365313
    observability-91365313 -->|"import"| config-5d44b7c3
    redis-05a10ae7 -->|"import"| config-5d44b7c3
```

## source-atlas/packages-067ef08c/config-5d44b7c3

# أطلس جميع ملفات Python / packages / config

4 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-3f58c343["__init__.py\npackages/config/__init__.py"]
    base-bee25b25["base.py\npackages/config/base.py"]
    loader-c8aaf848["loader.py\npackages/config/loader.py"]
    sections-a0ed9d71["sections.py\npackages/config/sections.py"]
    loader-c8aaf848 -->|"import"| base-bee25b25
    package-init-3f58c343 -->|"import"| base-bee25b25
    package-init-3f58c343 -->|"import"| loader-c8aaf848
    package-init-3f58c343 -->|"import"| sections-a0ed9d71
    sections-a0ed9d71 -->|"import"| base-bee25b25
```

## source-atlas/packages-067ef08c/database-befcb6d6

# أطلس جميع ملفات Python / packages / database

18 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-d9a2825b["__init__.py\npackages/database/__init__.py"]
    base-d68a6e8a["base.py\npackages/database/base.py"]
    database-f8ed9e78["database.py\npackages/database/database.py"]
    engine-aaa776a8["engine.py\npackages/database/engine.py"]
    errors-a917e614["errors.py\npackages/database/errors.py"]
    health-cef2a5f9["health.py\npackages/database/health.py"]
    ids-b6b6a93c["ids.py\npackages/database/ids.py"]
    migrations-f642a2e0["migrations\npackages/database/migrations/"]
    models-489781bb["models\npackages/database/models/"]
    repositories-896e48b5["repositories\npackages/database/repositories/"]
    repository-383e4161["repository.py\npackages/database/repository.py"]
    session-53d1cfaf["session.py\npackages/database/session.py"]
    database-f8ed9e78 -->|"import"| engine-aaa776a8
    database-f8ed9e78 -->|"import"| health-cef2a5f9
    database-f8ed9e78 -->|"import"| session-53d1cfaf
    migrations-f642a2e0 -->|"import"| models-489781bb
    migrations-f642a2e0 -->|"import"| package-init-d9a2825b
    models-489781bb -->|"import"| base-d68a6e8a
    models-489781bb -->|"import"| ids-b6b6a93c
    package-init-d9a2825b -->|"import"| base-d68a6e8a
    package-init-d9a2825b -->|"import"| database-f8ed9e78
    package-init-d9a2825b -->|"import"| engine-aaa776a8
    package-init-d9a2825b -->|"import"| health-cef2a5f9
    package-init-d9a2825b -->|"import"| ids-b6b6a93c
    package-init-d9a2825b -->|"import"| repository-383e4161
    package-init-d9a2825b -->|"import"| session-53d1cfaf
    repositories-896e48b5 -->|"import"| ids-b6b6a93c
    repositories-896e48b5 -->|"import"| models-489781bb
    repositories-896e48b5 -->|"import"| repository-383e4161
```

## source-atlas/packages-067ef08c/database-befcb6d6/migrations-f642a2e0

# أطلس جميع ملفات Python / packages / database / migrations

3 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    env-2f7305c4["env.py\npackages/database/migrations/env.py"]
    versions-75191722["versions\npackages/database/migrations/versions/"]
```

## source-atlas/packages-067ef08c/database-befcb6d6/migrations-f642a2e0/versions-75191722

# أطلس جميع ملفات Python / packages / database / migrations / versions

2 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    file-20260925-0757-23e84-193cf938["20260925_0757_23e849fe26bd_create_agents_and_security_events.py\npackages/database/migrations/versions/20260925_0757_23e849fe26bd_create_agents_and_security_events.py"]
    file-20260926-1900-5b8e2-9f717e27["20260926_1900_5b8e2c4f1a93_enable_rls_on_alembic_version.py\npackages/database/migrations/versions/20260926_1900_5b8e2c4f1a93_enable_rls_on_alembic_version.py"]
```

## source-atlas/packages-067ef08c/database-befcb6d6/models-489781bb

# أطلس جميع ملفات Python / packages / database / models

3 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-30c3be42["__init__.py\npackages/database/models/__init__.py"]
    agents-82d5872f["agents.py\npackages/database/models/agents.py"]
    security-events-0d481023["security_events.py\npackages/database/models/security_events.py"]
    package-init-30c3be42 -->|"import"| agents-82d5872f
    package-init-30c3be42 -->|"import"| security-events-0d481023
    security-events-0d481023 -->|"import"| agents-82d5872f
```

## source-atlas/packages-067ef08c/database-befcb6d6/repositories-896e48b5

# أطلس جميع ملفات Python / packages / database / repositories

3 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-57463c90["__init__.py\npackages/database/repositories/__init__.py"]
    agents-bfbc3041["agents.py\npackages/database/repositories/agents.py"]
    security-events-9e85f4b3["security_events.py\npackages/database/repositories/security_events.py"]
    package-init-57463c90 -->|"import"| agents-bfbc3041
    package-init-57463c90 -->|"import"| security-events-9e85f4b3
```

## source-atlas/packages-067ef08c/events-0cd81619

# أطلس جميع ملفات Python / packages / events

7 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-31064591["__init__.py\npackages/events/__init__.py"]
    agents-152efa34["agents.py\npackages/events/agents.py"]
    canonical-31b3e266["canonical\npackages/events/canonical/"]
    envelope-c7d9a2f5["envelope.py\npackages/events/envelope.py"]
    validation-f7b5a16d["validation.py\npackages/events/validation.py"]
    canonical-31b3e266 -->|"import"| envelope-c7d9a2f5
    canonical-31b3e266 -->|"import"| validation-f7b5a16d
    package-init-31064591 -->|"import"| envelope-c7d9a2f5
```

## source-atlas/packages-067ef08c/events-0cd81619/canonical-31b3e266

# أطلس جميع ملفات Python / packages / events / canonical

3 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-4ff30c1c["__init__.py\npackages/events/canonical/__init__.py"]
    codec-26634548["codec.py\npackages/events/canonical/codec.py"]
    v1-815e2d15["v1.py\npackages/events/canonical/v1.py"]
    codec-26634548 -->|"import"| package-init-4ff30c1c
    codec-26634548 -->|"import"| v1-815e2d15
    package-init-4ff30c1c -->|"import"| codec-26634548
    package-init-4ff30c1c -->|"import"| v1-815e2d15
```

## source-atlas/packages-067ef08c/kafka-d55bda7d

# أطلس جميع ملفات Python / packages / kafka

12 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-8341ccde["__init__.py\npackages/kafka/__init__.py"]
    admin-667248ba["admin.py\npackages/kafka/admin.py"]
    batch-consumer-a97fb84d["batch_consumer.py\npackages/kafka/batch_consumer.py"]
    clients-4bce1c35["clients.py\npackages/kafka/clients.py"]
    consumer-d43e66eb["consumer.py\npackages/kafka/consumer.py"]
    dead-letter-7a6d7962["dead_letter.py\npackages/kafka/dead_letter.py"]
    errors-34a5479d["errors.py\npackages/kafka/errors.py"]
    producer-d22266ba["producer.py\npackages/kafka/producer.py"]
    rebalance-6fa2f292["rebalance.py\npackages/kafka/rebalance.py"]
    retry-995406f3["retry.py\npackages/kafka/retry.py"]
    serialization-3583f2f3["serialization.py\npackages/kafka/serialization.py"]
    topics-d63096e3["topics.py\npackages/kafka/topics.py"]
    admin-667248ba -->|"import"| clients-4bce1c35
    admin-667248ba -->|"import"| errors-34a5479d
    admin-667248ba -->|"import"| topics-d63096e3
    batch-consumer-a97fb84d -->|"import"| clients-4bce1c35
    batch-consumer-a97fb84d -->|"import"| consumer-d43e66eb
    batch-consumer-a97fb84d -->|"import"| errors-34a5479d
    batch-consumer-a97fb84d -->|"import"| rebalance-6fa2f292
    batch-consumer-a97fb84d -->|"import"| retry-995406f3
    batch-consumer-a97fb84d -->|"import"| topics-d63096e3
    clients-4bce1c35 -->|"import"| errors-34a5479d
    consumer-d43e66eb -->|"import"| clients-4bce1c35
    consumer-d43e66eb -->|"import"| dead-letter-7a6d7962
    consumer-d43e66eb -->|"import"| errors-34a5479d
    consumer-d43e66eb -->|"import"| rebalance-6fa2f292
    consumer-d43e66eb -->|"import"| retry-995406f3
    consumer-d43e66eb -->|"import"| serialization-3583f2f3
    consumer-d43e66eb -->|"import"| topics-d63096e3
    dead-letter-7a6d7962 -->|"import"| producer-d22266ba
    dead-letter-7a6d7962 -->|"import"| topics-d63096e3
    package-init-8341ccde -->|"import"| admin-667248ba
    package-init-8341ccde -->|"import"| batch-consumer-a97fb84d
    package-init-8341ccde -->|"import"| clients-4bce1c35
    package-init-8341ccde -->|"import"| consumer-d43e66eb
    package-init-8341ccde -->|"import"| dead-letter-7a6d7962
    package-init-8341ccde -->|"import"| errors-34a5479d
    package-init-8341ccde -->|"import"| producer-d22266ba
    package-init-8341ccde -->|"import"| retry-995406f3
    package-init-8341ccde -->|"import"| serialization-3583f2f3
    package-init-8341ccde -->|"import"| topics-d63096e3
    producer-d22266ba -->|"import"| clients-4bce1c35
    producer-d22266ba -->|"import"| errors-34a5479d
    producer-d22266ba -->|"import"| retry-995406f3
    producer-d22266ba -->|"import"| serialization-3583f2f3
    producer-d22266ba -->|"import"| topics-d63096e3
    serialization-3583f2f3 -->|"import"| errors-34a5479d
```

## source-atlas/packages-067ef08c/observability-91365313

# أطلس جميع ملفات Python / packages / observability

8 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-fbb8f2a2["__init__.py\npackages/observability/__init__.py"]
    asgi-753996c9["asgi.py\npackages/observability/asgi.py"]
    context-6f68312b["context.py\npackages/observability/context.py"]
    formatting-5d062e9d["formatting.py\npackages/observability/formatting.py"]
    health-server-befbfbc6["health_server.py\npackages/observability/health_server.py"]
    logging-config-d0f1858d["logging_config.py\npackages/observability/logging_config.py"]
    metrics-8df564f8["metrics.py\npackages/observability/metrics.py"]
    redaction-3c2fa5d1["redaction.py\npackages/observability/redaction.py"]
    asgi-753996c9 -->|"import"| context-6f68312b
    formatting-5d062e9d -->|"import"| context-6f68312b
    formatting-5d062e9d -->|"import"| redaction-3c2fa5d1
    logging-config-d0f1858d -->|"import"| formatting-5d062e9d
    package-init-fbb8f2a2 -->|"import"| asgi-753996c9
    package-init-fbb8f2a2 -->|"import"| context-6f68312b
    package-init-fbb8f2a2 -->|"import"| formatting-5d062e9d
    package-init-fbb8f2a2 -->|"import"| logging-config-d0f1858d
    package-init-fbb8f2a2 -->|"import"| redaction-3c2fa5d1
```

## source-atlas/packages-067ef08c/redis-05a10ae7

# أطلس جميع ملفات Python / packages / redis

2 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-059654ce["__init__.py\npackages/redis/__init__.py"]
    client-5457bef5["client.py\npackages/redis/client.py"]
    package-init-059654ce -->|"import"| client-5457bef5
```

## source-atlas/scripts-4590d965

# أطلس جميع ملفات Python / scripts

4 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    generate-architecture-b9530333["generate_architecture.py\nscripts/generate_architecture.py"]
    generate-event-schemas-9f444b53["generate_event_schemas.py\nscripts/generate_event_schemas.py"]
    kafka-create-topics-13862aea["kafka_create_topics.py\nscripts/kafka_create_topics.py"]
    lab-phase1-ac543914["lab_phase1.py\nscripts/lab_phase1.py"]
```

## source-atlas/tests-6a62770c

# أطلس جميع ملفات Python / tests

103 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    e2e-b69b3b31["e2e\ntests/e2e/"]
    integration-343940c5["integration\ntests/integration/"]
    services-ffeea8e0["services.py\ntests/services.py"]
    unit-0abc9112["unit\ntests/unit/"]
    e2e-b69b3b31 -->|"import"| integration-343940c5
    e2e-b69b3b31 -->|"import"| services-ffeea8e0
    integration-343940c5 -->|"import"| services-ffeea8e0
    integration-343940c5 -->|"import"| unit-0abc9112
```

## source-atlas/tests-6a62770c/e2e-b69b3b31

# أطلس جميع ملفات Python / tests / e2e

9 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    conftest-23847a58["conftest.py\ntests/e2e/conftest.py"]
    phase1-be5ff7ae["phase1\ntests/e2e/phase1/"]
    test-phase1-pipeline-08c191c1["test_phase1_pipeline.py\ntests/e2e/test_phase1_pipeline.py"]
    test-phase1-pipeline-08c191c1 -->|"import"| phase1-be5ff7ae
```

## source-atlas/tests-6a62770c/e2e-b69b3b31/phase1-be5ff7ae

# أطلس جميع ملفات Python / tests / e2e / phase1

7 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    package-init-cbe46e95["__init__.py\ntests/e2e/phase1/__init__.py"]
    module-main-d405d2a3["__main__.py\ntests/e2e/phase1/__main__.py"]
    generator-242b9620["generator.py\ntests/e2e/phase1/generator.py"]
    infrastructure-5f6c1c2d["infrastructure.py\ntests/e2e/phase1/infrastructure.py"]
    ledger-ecd5cf68["ledger.py\ntests/e2e/phase1/ledger.py"]
    report-1acdaf75["report.py\ntests/e2e/phase1/report.py"]
    verification-10d86c65["verification.py\ntests/e2e/phase1/verification.py"]
    infrastructure-5f6c1c2d -->|"import"| generator-242b9620
    infrastructure-5f6c1c2d -->|"import"| ledger-ecd5cf68
    module-main-d405d2a3 -->|"import"| report-1acdaf75
    module-main-d405d2a3 -->|"import"| verification-10d86c65
    report-1acdaf75 -->|"import"| ledger-ecd5cf68
    report-1acdaf75 -->|"import"| verification-10d86c65
    verification-10d86c65 -->|"import"| generator-242b9620
    verification-10d86c65 -->|"import"| infrastructure-5f6c1c2d
    verification-10d86c65 -->|"import"| ledger-ecd5cf68
```

## source-atlas/tests-6a62770c/integration-343940c5

# أطلس جميع ملفات Python / tests / integration

18 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    api-bb0ac375["api\ntests/integration/api/"]
    database-2841bd76["database\ntests/integration/database/"]
    kafka-6a7e753c["kafka\ntests/integration/kafka/"]
    normalizer-9d20743d["normalizer\ntests/integration/normalizer/"]
    redis-3036b35d["redis\ntests/integration/redis/"]
    api-bb0ac375 -->|"import"| kafka-6a7e753c
    normalizer-9d20743d -->|"import"| database-2841bd76
    normalizer-9d20743d -->|"import"| kafka-6a7e753c
```

## source-atlas/tests-6a62770c/integration-343940c5/api-bb0ac375

# أطلس جميع ملفات Python / tests / integration / api

3 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    conftest-b85e1bda["conftest.py\ntests/integration/api/conftest.py"]
    helpers-af00fac6["helpers.py\ntests/integration/api/helpers.py"]
    test-ingestion-0167119d["test_ingestion.py\ntests/integration/api/test_ingestion.py"]
    conftest-b85e1bda -->|"import"| helpers-af00fac6
    test-ingestion-0167119d -->|"import"| helpers-af00fac6
```

## source-atlas/tests-6a62770c/integration-343940c5/database-2841bd76

# أطلس جميع ملفات Python / tests / integration / database

7 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    conftest-3ab29976["conftest.py\ntests/integration/database/conftest.py"]
    test-agent-registry-03e98a07["test_agent_registry.py\ntests/integration/database/test_agent_registry.py"]
    test-connectivity-08e38680["test_connectivity.py\ntests/integration/database/test_connectivity.py"]
    test-event-pagination-aece641d["test_event_pagination.py\ntests/integration/database/test_event_pagination.py"]
    test-migrations-abefe0df["test_migrations.py\ntests/integration/database/test_migrations.py"]
    test-security-events-2b3430ab["test_security_events.py\ntests/integration/database/test_security_events.py"]
    test-supabase-roles-baaae0be["test_supabase_roles.py\ntests/integration/database/test_supabase_roles.py"]
    test-migrations-abefe0df -->|"import"| conftest-3ab29976
    test-security-events-2b3430ab -->|"import"| conftest-3ab29976
```

## source-atlas/tests-6a62770c/integration-343940c5/kafka-6a7e753c

# أطلس جميع ملفات Python / tests / integration / kafka

4 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    conftest-6684f43a["conftest.py\ntests/integration/kafka/conftest.py"]
    helpers-82d61e30["helpers.py\ntests/integration/kafka/helpers.py"]
    test-caught-up-5af1c17a["test_caught_up.py\ntests/integration/kafka/test_caught_up.py"]
    test-kafka-29182893["test_kafka.py\ntests/integration/kafka/test_kafka.py"]
    test-caught-up-5af1c17a -->|"import"| helpers-82d61e30
    test-kafka-29182893 -->|"import"| helpers-82d61e30
```

## source-atlas/tests-6a62770c/integration-343940c5/normalizer-9d20743d

# أطلس جميع ملفات Python / tests / integration / normalizer

2 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    conftest-f5801a0a["conftest.py\ntests/integration/normalizer/conftest.py"]
    test-normalizer-07e37a5c["test_normalizer.py\ntests/integration/normalizer/test_normalizer.py"]
```

## source-atlas/tests-6a62770c/integration-343940c5/redis-3036b35d

# أطلس جميع ملفات Python / tests / integration / redis

2 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    conftest-101f847d["conftest.py\ntests/integration/redis/conftest.py"]
    test-redis-8b665f4b["test_redis.py\ntests/integration/redis/test_redis.py"]
```

## source-atlas/tests-6a62770c/unit-0abc9112

# أطلس جميع ملفات Python / tests / unit

75 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    agent-64fbc4d0["agent\ntests/unit/agent/"]
    api-20972ae4["api\ntests/unit/api/"]
    config-e7750a3e["config\ntests/unit/config/"]
    conftest-f4932572["conftest.py\ntests/unit/conftest.py"]
    database-c3e35533["database\ntests/unit/database/"]
    events-eff6a9f6["events\ntests/unit/events/"]
    kafka-4c6c07bd["kafka\ntests/unit/kafka/"]
    log-capture-33c3f54e["log_capture.py\ntests/unit/log_capture.py"]
    normalizer-c9a27128["normalizer\ntests/unit/normalizer/"]
    observability-8e1708d9["observability\ntests/unit/observability/"]
    redis-9ba91979["redis\ntests/unit/redis/"]
    agent-64fbc4d0 -->|"import"| api-20972ae4
    agent-64fbc4d0 -->|"import"| events-eff6a9f6
    agent-64fbc4d0 -->|"import"| log-capture-33c3f54e
    api-20972ae4 -->|"import"| events-eff6a9f6
    api-20972ae4 -->|"import"| kafka-4c6c07bd
    api-20972ae4 -->|"import"| log-capture-33c3f54e
    api-20972ae4 -->|"import"| redis-9ba91979
    conftest-f4932572 -->|"import"| log-capture-33c3f54e
    database-c3e35533 -->|"import"| events-eff6a9f6
    kafka-4c6c07bd -->|"import"| log-capture-33c3f54e
    normalizer-c9a27128 -->|"import"| events-eff6a9f6
    normalizer-c9a27128 -->|"import"| kafka-4c6c07bd
    normalizer-c9a27128 -->|"import"| log-capture-33c3f54e
    observability-8e1708d9 -->|"import"| log-capture-33c3f54e
```

## source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0

# أطلس جميع ملفات Python / tests / unit / agent

تجميع للعرض مع الاحتفاظ بكل الملفات. ترتيب الملفات أبجدي ولا يدل على ترتيب التنفيذ.

```mermaid
graph LR
    part-1-7ac550d4["ملفات 1\ntests/unit/agent"]
    part-2-8d43fc15["ملفات 2\ntests/unit/agent"]
```

## source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4

# أطلس جميع ملفات Python / tests / unit / agent / part-1

10 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    fakes-407455ab["fakes.py\ntests/unit/agent/fakes.py"]
    test-agent-aaac218b["test_agent.py\ntests/unit/agent/test_agent.py"]
    test-batcher-cc3ff5a5["test_batcher.py\ntests/unit/agent/test_batcher.py"]
    test-cli-705e3784["test_cli.py\ntests/unit/agent/test_cli.py"]
    test-client-89c6ad1f["test_client.py\ntests/unit/agent/test_client.py"]
    test-collector-settings-e243467d["test_collector_settings.py\ntests/unit/agent/test_collector_settings.py"]
    test-collectors-d93ee374["test_collectors.py\ntests/unit/agent/test_collectors.py"]
    test-contract-00ed625e["test_contract.py\ntests/unit/agent/test_contract.py"]
    test-identity-and-backof-85352e8c["test_identity_and_backoff.py\ntests/unit/agent/test_identity_and_backoff.py"]
    test-network-collectors-70a4eefe["test_network_collectors.py\ntests/unit/agent/test_network_collectors.py"]
    test-agent-aaac218b -->|"import"| fakes-407455ab
    test-batcher-cc3ff5a5 -->|"import"| fakes-407455ab
    test-collector-settings-e243467d -->|"import"| fakes-407455ab
    test-collectors-d93ee374 -->|"import"| fakes-407455ab
    test-contract-00ed625e -->|"import"| fakes-407455ab
    test-identity-and-backof-85352e8c -->|"import"| fakes-407455ab
    test-network-collectors-70a4eefe -->|"import"| fakes-407455ab
```

## source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-2-8d43fc15

# أطلس جميع ملفات Python / tests / unit / agent / part-2

6 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    test-spool-47943cee["test_spool.py\ntests/unit/agent/test_spool.py"]
    test-spool-crypto-be8b169c["test_spool_crypto.py\ntests/unit/agent/test_spool_crypto.py"]
    test-syscall-collectors-ed44d89e["test_syscall_collectors.py\ntests/unit/agent/test_syscall_collectors.py"]
    test-syslog-collector-bb6abd98["test_syslog_collector.py\ntests/unit/agent/test_syslog_collector.py"]
    test-tail-34dc1683["test_tail.py\ntests/unit/agent/test_tail.py"]
    test-windows-collectors-d728d3b8["test_windows_collectors.py\ntests/unit/agent/test_windows_collectors.py"]
```

## source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4

# أطلس جميع ملفات Python / tests / unit / api

10 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    fakes-34957850["fakes.py\ntests/unit/api/fakes.py"]
    test-app-92c5f90c["test_app.py\ntests/unit/api/test_app.py"]
    test-components-346a4a5d["test_components.py\ntests/unit/api/test_components.py"]
    test-errors-cb08f0f2["test_errors.py\ntests/unit/api/test_errors.py"]
    test-host-binding-b2a2178d["test_host_binding.py\ntests/unit/api/test_host_binding.py"]
    test-ingest-batch-46aca2bb["test_ingest_batch.py\ntests/unit/api/test_ingest_batch.py"]
    test-ingest-event-75081f6f["test_ingest_event.py\ntests/unit/api/test_ingest_event.py"]
    test-ingestion-validatio-74ad51a8["test_ingestion_validation.py\ntests/unit/api/test_ingestion_validation.py"]
    test-openapi-47847fad["test_openapi.py\ntests/unit/api/test_openapi.py"]
    test-resilience-fb40500d["test_resilience.py\ntests/unit/api/test_resilience.py"]
    test-app-92c5f90c -->|"import"| fakes-34957850
    test-errors-cb08f0f2 -->|"import"| fakes-34957850
    test-host-binding-b2a2178d -->|"import"| fakes-34957850
    test-ingest-batch-46aca2bb -->|"import"| fakes-34957850
    test-ingest-event-75081f6f -->|"import"| fakes-34957850
    test-ingestion-validatio-74ad51a8 -->|"import"| fakes-34957850
    test-openapi-47847fad -->|"import"| fakes-34957850
    test-resilience-fb40500d -->|"import"| fakes-34957850
```

## source-atlas/tests-6a62770c/unit-0abc9112/config-e7750a3e

# أطلس جميع ملفات Python / tests / unit / config

6 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    conftest-e818b281["conftest.py\ntests/unit/config/conftest.py"]
    test-documentation-a1aee982["test_documentation.py\ntests/unit/config/test_documentation.py"]
    test-environments-71519679["test_environments.py\ntests/unit/config/test_environments.py"]
    test-ingest-client-hosts-937e329e["test_ingest_client_hosts.py\ntests/unit/config/test_ingest_client_hosts.py"]
    test-secret-safety-e2bcb06b["test_secret_safety.py\ntests/unit/config/test_secret_safety.py"]
    test-sections-2bcb7583["test_sections.py\ntests/unit/config/test_sections.py"]
```

## source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533

# أطلس جميع ملفات Python / tests / unit / database

9 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    conftest-a53bf1c2["conftest.py\ntests/unit/database/conftest.py"]
    test-base-e0cb0c06["test_base.py\ntests/unit/database/test_base.py"]
    test-database-da54c16a["test_database.py\ntests/unit/database/test_database.py"]
    test-engine-e1b16b82["test_engine.py\ntests/unit/database/test_engine.py"]
    test-ids-3137afc1["test_ids.py\ntests/unit/database/test_ids.py"]
    test-models-4722c263["test_models.py\ntests/unit/database/test_models.py"]
    test-repository-d9addc04["test_repository.py\ntests/unit/database/test_repository.py"]
    test-schema-migration-d5779b26["test_schema_migration.py\ntests/unit/database/test_schema_migration.py"]
    test-security-event-repo-6ed27e4f["test_security_event_repository.py\ntests/unit/database/test_security_event_repository.py"]
```

## source-atlas/tests-6a62770c/unit-0abc9112/events-eff6a9f6

# أطلس جميع ملفات Python / tests / unit / events

6 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    canonical-c81e1287["canonical\ntests/unit/events/canonical/"]
    test-envelope-841d6a18["test_envelope.py\ntests/unit/events/test_envelope.py"]
```

## source-atlas/tests-6a62770c/unit-0abc9112/events-eff6a9f6/canonical-c81e1287

# أطلس جميع ملفات Python / tests / unit / events / canonical

5 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    samples-09b563f7["samples.py\ntests/unit/events/canonical/samples.py"]
    test-codec-c0ca3210["test_codec.py\ntests/unit/events/canonical/test_codec.py"]
    test-metadata-330d52f1["test_metadata.py\ntests/unit/events/canonical/test_metadata.py"]
    test-models-6ae6f5b3["test_models.py\ntests/unit/events/canonical/test_models.py"]
    test-schema-contract-0a910af9["test_schema_contract.py\ntests/unit/events/canonical/test_schema_contract.py"]
    test-codec-c0ca3210 -->|"import"| samples-09b563f7
    test-metadata-330d52f1 -->|"import"| samples-09b563f7
    test-models-6ae6f5b3 -->|"import"| samples-09b563f7
```

## source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd

# أطلس جميع ملفات Python / tests / unit / kafka

10 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    fakes-ffa9e2f6["fakes.py\ntests/unit/kafka/fakes.py"]
    test-admin-f02ccbb5["test_admin.py\ntests/unit/kafka/test_admin.py"]
    test-batch-consumer-33002dfd["test_batch_consumer.py\ntests/unit/kafka/test_batch_consumer.py"]
    test-clients-c33a4869["test_clients.py\ntests/unit/kafka/test_clients.py"]
    test-consumer-34e53788["test_consumer.py\ntests/unit/kafka/test_consumer.py"]
    test-dead-letter-62217830["test_dead_letter.py\ntests/unit/kafka/test_dead_letter.py"]
    test-producer-235025c1["test_producer.py\ntests/unit/kafka/test_producer.py"]
    test-retry-1b2f3bc4["test_retry.py\ntests/unit/kafka/test_retry.py"]
    test-serialization-7f01441c["test_serialization.py\ntests/unit/kafka/test_serialization.py"]
    test-topics-76fc90a2["test_topics.py\ntests/unit/kafka/test_topics.py"]
    test-batch-consumer-33002dfd -->|"import"| fakes-ffa9e2f6
    test-consumer-34e53788 -->|"import"| fakes-ffa9e2f6
    test-dead-letter-62217830 -->|"import"| fakes-ffa9e2f6
    test-producer-235025c1 -->|"import"| fakes-ffa9e2f6
    test-retry-1b2f3bc4 -->|"import"| fakes-ffa9e2f6
    test-serialization-7f01441c -->|"import"| fakes-ffa9e2f6
```

## source-atlas/tests-6a62770c/unit-0abc9112/normalizer-c9a27128

# أطلس جميع ملفات Python / tests / unit / normalizer

7 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    fakes-426e04da["fakes.py\ntests/unit/normalizer/fakes.py"]
    test-components-e4d18b4e["test_components.py\ntests/unit/normalizer/test_components.py"]
    test-host-scope-d7dc2aa4["test_host_scope.py\ntests/unit/normalizer/test_host_scope.py"]
    test-normalization-1b837837["test_normalization.py\ntests/unit/normalizer/test_normalization.py"]
    test-pipeline-83961e3b["test_pipeline.py\ntests/unit/normalizer/test_pipeline.py"]
    test-remediation-cb0bef97["test_remediation.py\ntests/unit/normalizer/test_remediation.py"]
    test-service-e6d1b098["test_service.py\ntests/unit/normalizer/test_service.py"]
    test-components-e4d18b4e -->|"import"| fakes-426e04da
    test-host-scope-d7dc2aa4 -->|"import"| fakes-426e04da
    test-normalization-1b837837 -->|"import"| fakes-426e04da
    test-pipeline-83961e3b -->|"import"| fakes-426e04da
    test-remediation-cb0bef97 -->|"import"| fakes-426e04da
    test-service-e6d1b098 -->|"import"| fakes-426e04da
```

## source-atlas/tests-6a62770c/unit-0abc9112/observability-8e1708d9

# أطلس جميع ملفات Python / tests / unit / observability

7 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    test-asgi-0b83258e["test_asgi.py\ntests/unit/observability/test_asgi.py"]
    test-context-741737fe["test_context.py\ntests/unit/observability/test_context.py"]
    test-formatter-80db5f70["test_formatter.py\ntests/unit/observability/test_formatter.py"]
    test-health-server-af4d06c6["test_health_server.py\ntests/unit/observability/test_health_server.py"]
    test-log-extra-keys-3ed6e334["test_log_extra_keys.py\ntests/unit/observability/test_log_extra_keys.py"]
    test-logging-config-b43fbe03["test_logging_config.py\ntests/unit/observability/test_logging_config.py"]
    test-redaction-64c2cf91["test_redaction.py\ntests/unit/observability/test_redaction.py"]
```

## source-atlas/tests-6a62770c/unit-0abc9112/redis-9ba91979

# أطلس جميع ملفات Python / tests / unit / redis

2 ملف Python. السهم A → B يعني أن A يستورد B مباشرة أو عبر تصريح from؛ ليس مخطط استدعاءات دوال. تظهر علاقات الأشقاء داخل هذا المجلد، والقائمة الكاملة في وصف كل ملف وsource-inventory.json.

```mermaid
graph LR
    fakes-fe675cba["fakes.py\ntests/unit/redis/fakes.py"]
    test-client-a680f984["test_client.py\ntests/unit/redis/test_client.py"]
    test-client-a680f984 -->|"import"| fakes-fe675cba
```

## state-transitions

# حالات تسليم حدث من Agent

المخطط يصف حالة تسليم الحدث محلياً. قيم AgentStatus في قاعدة البيانات تعداد مستقل؛ لا توجد هنا خدمة دورية تغير active إلى inactive تلقائياً.

```mermaid
graph LR
    collected-3fbf66a3["حدث مجموع\napps/agent/agent.py"]
    queued-7772d0a2["Queued\napps/agent/spool.py"]
    sending-34e3c224["Sending\napps/agent/batcher.py"]
    retrying-ce35469e["Retrying\napps/agent/backoff.py"]
    splitting-4860397b["Split batch\napps/agent/batcher.py"]
    acknowledged-47b65891["Acknowledged\napps/agent/spool.py"]
    quarantined-cd43af97["Quarantined\napps/agent/spool.py"]
    stopped-ac5e6b35["Stopped / restart\napps/agent/agent.py"]
    collected-3fbf66a3 -->|"append + checkpoints ذرياً"| queued-7772d0a2
    queued-7772d0a2 -->|"حجم دفعة أو مؤقت وبعد التسجيل"| sending-34e3c224
    sending-34e3c224 -->|"مقبول كلياً أو جزئياً"| acknowledged-47b65891
    sending-34e3c224 -->|"رفض دائم لكل حدث"| quarantined-cd43af97
    sending-34e3c224 -->|"عطل مؤقت أو429 أوإعداد خاطئ"| retrying-ce35469e
    retrying-ce35469e -->|"انتهاء الانتظار"| sending-34e3c224
    sending-34e3c224 -->|"400 / 413"| splitting-4860397b
    splitting-4860397b -->|"حجم أصغر"| sending-34e3c224
    splitting-4860397b -->|"حدث منفرد مرفوض"| quarantined-cd43af97
    queued-7772d0a2 -->|"إيقاف العملية"| stopped-ac5e6b35
    stopped-ac5e6b35 -->|"فتح SQLite بعد إعادة التشغيل"| queued-7772d0a2
    classDef concern fill:#f38ba8,stroke:#f38ba8,color:#1e1e2e
    class quarantined-cd43af97 concern
    classDef store fill:#a6e3a1,stroke:#a6e3a1,color:#1e1e2e
    class queued-7772d0a2 store
```

## storage

# التخزين ونموذج البيانات

العلاقة هي وكيل واحد إلى أحداث كثيرة، والحدث قد يحمل agent_id فارغاً. payload هو السجل الكامل، والأعمدة الأخرى إسقاط للاستعلام والفهرسة. لا توجد نسخة بيانات PostgreSQL حية ضمن ملفات المشروع.

```mermaid
graph LR
    sqlite-b4e044b3["SQLite spool\napps/agent/spool.py"]
    cipher-aea682f5["PayloadCipher\napps/agent/spool_crypto.py"]
    database-a595a819["Database / session\npackages/database/database.py"]
    agents-27a70e32["adis.agents\npackages/database/models/agents.py"]
    events-e0f98163["adis.security_events\npackages/database/models/security_events.py"]
    migrations-20afa590["Alembic / SQL / RLS\npackages/database/migrations/"]
    redis-481f0ce3["Redis transient\npackages/redis/client.py"]
    kafka-4782bb1e["Kafka retention\npackages/kafka/topics.py"]
    cipher-aea682f5 -->|"seal / open"| sqlite-b4e044b3
    database-a595a819 -->|"AgentRepository.upsert_registrations"| agents-27a70e32
    database-a595a819 -->|"SecurityEventRepository"| events-e0f98163
    events-e0f98163 -->|"agent_id -> id / ON DELETE SET NULL"| agents-27a70e32
    migrations-20afa590 -->|"إنشاء وقيود وRLS"| agents-27a70e32
    migrations-20afa590 -->|"إنشاء وفهارس وRLS"| events-e0f98163
    kafka-4782bb1e -->|"Normalizer يخزن القياس المقبول"| database-a595a819
    redis-481f0ce3 -->|"يضبط الإدخال قبل النشر عبر API"| kafka-4782bb1e
    classDef store fill:#a6e3a1,stroke:#a6e3a1,color:#1e1e2e
    class sqlite-b4e044b3,agents-27a70e32,events-e0f98163,redis-481f0ce3,kafka-4782bb1e store
```
