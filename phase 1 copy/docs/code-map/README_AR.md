# مخطط كود ADIS — المرحلة الأولى

تم إنشاء المخططات باستخدام [oh-my-mermaid](https://github.com/oh-my-mermaid/oh-my-mermaid) من النسخة المحلية لهذا المشروع.

يغطي الأطلس **212 ملف Python** و**32 ملف بنية وتشغيل**، مع **79 مخططاً** قابلاً للتوسّع. تاريخ التوليد UTC: `2026-10-23T19:13:31.154007+00:00`.

## العرض التفاعلي

من مجلد المشروع:

```powershell
.\scripts\view-architecture.ps1
```

ثم افتح http://localhost:3035. اختر المنظور ثم اضغط مجموعة لتوسيعها أو عقدة لقراءة وصفها. إذا كان المنفذ مشغولاً يختار omm المنفذ التالي ويطبعه في الطرفية.

الأداة مثبّتة محلياً في `.tools/omm` من حزمة مبنية من المستودع المحدد؛ المجلد مستبعد من Git. عند غيابها يستخدم السكربت npm exec للإصدار 0.2.0. عارض Mermaid يستعين بمكتبات CDN ويحتاج اتصالاً عند أول تحميل.

## المناظير

| المنظور | المحتوى |
|---|---|
| [command-surface](../../.omm/command-surface/description.md) | نقاط الدخول والأدوات |
| [data-flow](../../.omm/data-flow/description.md) | تدفق البيانات والتسليم |
| [dependency-map](../../.omm/dependency-map/description.md) | اعتماديات الوحدات المستخرجة من الكود |
| [external-integrations](../../.omm/external-integrations/description.md) | التشغيل والتكاملات الخارجية |
| [overall-architecture](../../.omm/overall-architecture/description.md) | البنية العامة للمرحلة الأولى |
| [request-lifecycle](../../.omm/request-lifecycle/description.md) | دورة طلب الإدخال |
| [resource-atlas](../../.omm/resource-atlas/description.md) | موارد البنية والتشغيل |
| [source-atlas](../../.omm/source-atlas/description.md) | أطلس جميع ملفات Python |
| [state-transitions](../../.omm/state-transitions/description.md) | حالات تسليم حدث من Agent |
| [storage](../../.omm/storage/description.md) | التخزين ونموذج البيانات |

## حدود ودقة الخريطة

- البنية ومسارات الطلب والتسليم راجعت من الملفات الفعلية؛ لا تعتمد على تقارير تاريخية قد تذكر خدمات مراحل لاحقة.
- أطلس الملفات والواردات والتعريفات مولد من AST دون استيراد التطبيقات. يشمل ملفات التهيئة والاختبارات والمساعدات والترحيلات.
- الواردات قد تقع في دالة أو شرط منصة أو TYPE_CHECKING؛ السهم لا يعني أن المسار ينفذ دائماً. الاستدعاءات الديناميكية وانعكاس الأنواع ليست محلولة.
- مخططات المجلدات تعرض علاقات الأشقاء؛ الواردات العابرة للمجلدات متاحة كاملة في وصف الملف وJSON وخريطة الاعتماديات المجمعة.
- المخططات التحليلية ليست فحصاً لخدمات حية. 202 يعني قبول الإدخال، والتسليم إلى Kafka at-least-once؛ النشر وDB commit ليسا معاملة موزعة ذرية.
- لا يقرأ التوليد `.env` أو `.adis-lab` أو أي سجلات وبيانات تشغيل. لا توجد خوارزميات كشف أو تدريب في هذه النسخة.

## إعادة التوليد

```powershell
python scripts/generate_architecture.py
```

يتطلب Python 3.12 وNode والأداة المحلية. يمكن تمرير `--omm-cli` لمسار dist/cli.js آخر متوافق. لا يعيد كتابة الحقول المتطابقة. المناظير المعمارية في reviewed_perspectives تحتاج مراجعة بشرية عند تغيير سلوك النظام؛ الأطلس والواردات والتعدادات تستخرج تلقائياً.

للتحقق: ثبّت أدوات الفحص بـ `npm install --prefix .tools/diagram-validation mermaid@11 jsdom@24 --ignore-scripts` ثم نفّذ `node scripts/verify_architecture.mjs`. يشمل الفحص كل المخططات المتداخلة، وليس المناظير العليا فقط. تحذيرات omm من نوع node-count إرشادية؛ محلله الخفيف قد يحسب بعض تسميات الأسهم كعقد إضافية، لذلك يفحص السكربت صياغة Mermaid بشكل مستقل ويعد العقد المعلنة فعلياً.

للمشاركة دون العارض: [كل المخططات في Markdown](DIAGRAMS_AR.md). قائمة الملفات والتعريفات والواردات والبصمات وموارد التشغيل في [source-inventory.json](source-inventory.json).

## فهرس ملفات Python

| الملف | سطور | تعريفات علوية | وصف داخل omm |
|---|---:|---:|---|
| [apps/__init__.py](../../apps/__init__.py) | 1 | 0 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/package-init-73bc9938/description.md) |
| [apps/agent/__init__.py](../../apps/agent/__init__.py) | 4 | 0 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/package-init-fb7f607a/description.md) |
| [apps/agent/__main__.py](../../apps/agent/__main__.py) | 206 | 8 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/module-main-c6e8bf74/description.md) |
| [apps/agent/agent.py](../../apps/agent/agent.py) | 438 | 6 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/agent-e2f8c3ff/description.md) |
| [apps/agent/backoff.py](../../apps/agent/backoff.py) | 53 | 2 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/backoff-57b9a88f/description.md) |
| [apps/agent/batcher.py](../../apps/agent/batcher.py) | 199 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/batcher-d1e72e20/description.md) |
| [apps/agent/client.py](../../apps/agent/client.py) | 231 | 9 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/client-d47c5291/description.md) |
| [apps/agent/collectors/__init__.py](../../apps/agent/collectors/__init__.py) | 49 | 0 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/package-init-8c3361ff/description.md) |
| [apps/agent/collectors/base.py](../../apps/agent/collectors/base.py) | 59 | 3 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/base-27574eaa/description.md) |
| [apps/agent/collectors/flows.py](../../apps/agent/collectors/flows.py) | 293 | 11 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/flows-a2075897/description.md) |
| [apps/agent/collectors/live_capture.py](../../apps/agent/collectors/live_capture.py) | 480 | 14 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/live-capture-a94422d1/description.md) |
| [apps/agent/collectors/logfile.py](../../apps/agent/collectors/logfile.py) | 165 | 3 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/logfile-14ce70ae/description.md) |
| [apps/agent/collectors/netflow.py](../../apps/agent/collectors/netflow.py) | 447 | 12 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/netflow-57286a44/description.md) |
| [apps/agent/collectors/packets.py](../../apps/agent/collectors/packets.py) | 330 | 12 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/packets-5d18dc13/description.md) |
| [apps/agent/collectors/pcap.py](../../apps/agent/collectors/pcap.py) | 152 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/pcap-fac7f9fc/description.md) |
| [apps/agent/collectors/sessions.py](../../apps/agent/collectors/sessions.py) | 186 | 3 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/sessions-4737dcfe/description.md) |
| [apps/agent/collectors/simulation.py](../../apps/agent/collectors/simulation.py) | 246 | 6 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-1-f7f041bb/simulation-c46ccebc/description.md) |
| [apps/agent/collectors/syscalls.py](../../apps/agent/collectors/syscalls.py) | 503 | 12 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-2-08c299a9/syscalls-0bb69ec1/description.md) |
| [apps/agent/collectors/syslog.py](../../apps/agent/collectors/syslog.py) | 712 | 11 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-2-08c299a9/syslog-a3f53217/description.md) |
| [apps/agent/collectors/tail.py](../../apps/agent/collectors/tail.py) | 300 | 13 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-2-08c299a9/tail-f53a8d59/description.md) |
| [apps/agent/collectors/windows_auth.py](../../apps/agent/collectors/windows_auth.py) | 375 | 10 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-2-08c299a9/windows-auth-730da24c/description.md) |
| [apps/agent/collectors/windows_events.py](../../apps/agent/collectors/windows_events.py) | 740 | 26 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/collectors-a8ebb2e6/part-2-08c299a9/windows-events-d52f421a/description.md) |
| [apps/agent/identity.py](../../apps/agent/identity.py) | 147 | 7 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/identity-472d20f3/description.md) |
| [apps/agent/registration.py](../../apps/agent/registration.py) | 129 | 4 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/registration-65b783e5/description.md) |
| [apps/agent/settings.py](../../apps/agent/settings.py) | 11 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/settings-98303aad/description.md) |
| [apps/agent/spool.py](../../apps/agent/spool.py) | 442 | 9 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/spool-cc7a4426/description.md) |
| [apps/agent/spool_crypto.py](../../apps/agent/spool_crypto.py) | 261 | 9 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/agent-a9744724/spool-crypto-95d18c8f/description.md) |
| [apps/api/__init__.py](../../apps/api/__init__.py) | 5 | 0 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/package-init-296bdda3/description.md) |
| [apps/api/__main__.py](../../apps/api/__main__.py) | 45 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/module-main-b53287ba/description.md) |
| [apps/api/app.py](../../apps/api/app.py) | 160 | 3 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/app-d3e7ce67/description.md) |
| [apps/api/auth.py](../../apps/api/auth.py) | 88 | 3 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/auth-2189316b/description.md) |
| [apps/api/dependencies.py](../../apps/api/dependencies.py) | 98 | 4 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/dependencies-4d25bc1e/description.md) |
| [apps/api/errors.py](../../apps/api/errors.py) | 158 | 8 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/errors-18cf07b5/description.md) |
| [apps/api/metrics.py](../../apps/api/metrics.py) | 34 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/metrics-510ffb67/description.md) |
| [apps/api/publisher.py](../../apps/api/publisher.py) | 193 | 4 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/publisher-31b77290/description.md) |
| [apps/api/rate_limit.py](../../apps/api/rate_limit.py) | 193 | 5 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/rate-limit-856e335f/description.md) |
| [apps/api/routes/__init__.py](../../apps/api/routes/__init__.py) | 1 | 0 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/routes-d6b9d192/package-init-a236b59d/description.md) |
| [apps/api/routes/events.py](../../apps/api/routes/events.py) | 311 | 12 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/routes-d6b9d192/events-87e9e496/description.md) |
| [apps/api/routes/health.py](../../apps/api/routes/health.py) | 42 | 2 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/routes-d6b9d192/health-4b8504a1/description.md) |
| [apps/api/routes/metrics.py](../../apps/api/routes/metrics.py) | 21 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/routes-d6b9d192/metrics-3aee4aa5/description.md) |
| [apps/api/schemas.py](../../apps/api/schemas.py) | 48 | 5 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/schemas-00458bd4/description.md) |
| [apps/api/services.py](../../apps/api/services.py) | 32 | 2 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/services-8051e7c9/description.md) |
| [apps/api/settings.py](../../apps/api/settings.py) | 11 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/api-19055a76/settings-d36ff470/description.md) |
| [apps/normalizer/__init__.py](../../apps/normalizer/__init__.py) | 6 | 0 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/package-init-4c7bba38/description.md) |
| [apps/normalizer/__main__.py](../../apps/normalizer/__main__.py) | 49 | 2 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/module-main-f415ba7b/description.md) |
| [apps/normalizer/errors.py](../../apps/normalizer/errors.py) | 55 | 4 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/errors-b1d69832/description.md) |
| [apps/normalizer/metrics.py](../../apps/normalizer/metrics.py) | 59 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/metrics-25a47636/description.md) |
| [apps/normalizer/normalization.py](../../apps/normalizer/normalization.py) | 438 | 22 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/normalization-2357dde9/description.md) |
| [apps/normalizer/pipeline.py](../../apps/normalizer/pipeline.py) | 628 | 16 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/pipeline-9912a7de/description.md) |
| [apps/normalizer/publisher.py](../../apps/normalizer/publisher.py) | 50 | 2 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/publisher-f8ca5ce4/description.md) |
| [apps/normalizer/service.py](../../apps/normalizer/service.py) | 227 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/service-a74e299c/description.md) |
| [apps/normalizer/settings.py](../../apps/normalizer/settings.py) | 10 | 1 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/settings-132e1e61/description.md) |
| [apps/normalizer/store.py](../../apps/normalizer/store.py) | 83 | 4 | [تفاصيل](../../.omm/source-atlas/apps-2e22f74c/normalizer-ddfffb32/store-ad766e8f/description.md) |
| [packages/__init__.py](../../packages/__init__.py) | 1 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/package-init-344274a4/description.md) |
| [packages/config/__init__.py](../../packages/config/__init__.py) | 58 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/config-5d44b7c3/package-init-3f58c343/description.md) |
| [packages/config/base.py](../../packages/config/base.py) | 152 | 4 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/config-5d44b7c3/base-bee25b25/description.md) |
| [packages/config/loader.py](../../packages/config/loader.py) | 82 | 3 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/config-5d44b7c3/loader-c8aaf848/description.md) |
| [packages/config/sections.py](../../packages/config/sections.py) | 835 | 35 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/config-5d44b7c3/sections-a0ed9d71/description.md) |
| [packages/database/__init__.py](../../packages/database/__init__.py) | 31 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/package-init-d9a2825b/description.md) |
| [packages/database/base.py](../../packages/database/base.py) | 41 | 1 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/base-d68a6e8a/description.md) |
| [packages/database/database.py](../../packages/database/database.py) | 115 | 1 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/database-f8ed9e78/description.md) |
| [packages/database/engine.py](../../packages/database/engine.py) | 95 | 4 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/engine-aaa776a8/description.md) |
| [packages/database/errors.py](../../packages/database/errors.py) | 36 | 2 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/errors-a917e614/description.md) |
| [packages/database/health.py](../../packages/database/health.py) | 61 | 3 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/health-cef2a5f9/description.md) |
| [packages/database/ids.py](../../packages/database/ids.py) | 28 | 1 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/ids-b6b6a93c/description.md) |
| [packages/database/migrations/env.py](../../packages/database/migrations/env.py) | 108 | 5 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/migrations-f642a2e0/env-2f7305c4/description.md) |
| [packages/database/migrations/versions/20260925_0757_23e849fe26bd_create_agents_and_security_events.py](../../packages/database/migrations/versions/20260925_0757_23e849fe26bd_create_agents_and_security_events.py) | 133 | 3 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/migrations-f642a2e0/versions-75191722/file-20260925-0757-23e84-193cf938/description.md) |
| [packages/database/migrations/versions/20260926_1900_5b8e2c4f1a93_enable_rls_on_alembic_version.py](../../packages/database/migrations/versions/20260926_1900_5b8e2c4f1a93_enable_rls_on_alembic_version.py) | 31 | 2 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/migrations-f642a2e0/versions-75191722/file-20260926-1900-5b8e2-9f717e27/description.md) |
| [packages/database/models/__init__.py](../../packages/database/models/__init__.py) | 6 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/models-489781bb/package-init-30c3be42/description.md) |
| [packages/database/models/agents.py](../../packages/database/models/agents.py) | 86 | 4 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/models-489781bb/agents-82d5872f/description.md) |
| [packages/database/models/security_events.py](../../packages/database/models/security_events.py) | 83 | 1 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/models-489781bb/security-events-0d481023/description.md) |
| [packages/database/repositories/__init__.py](../../packages/database/repositories/__init__.py) | 22 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/repositories-896e48b5/package-init-57463c90/description.md) |
| [packages/database/repositories/agents.py](../../packages/database/repositories/agents.py) | 105 | 2 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/repositories-896e48b5/agents-bfbc3041/description.md) |
| [packages/database/repositories/security_events.py](../../packages/database/repositories/security_events.py) | 297 | 12 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/repositories-896e48b5/security-events-9e85f4b3/description.md) |
| [packages/database/repository.py](../../packages/database/repository.py) | 47 | 1 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/repository-383e4161/description.md) |
| [packages/database/session.py](../../packages/database/session.py) | 14 | 1 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/database-befcb6d6/session-53d1cfaf/description.md) |
| [packages/events/__init__.py](../../packages/events/__init__.py) | 21 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/events-0cd81619/package-init-31064591/description.md) |
| [packages/events/agents.py](../../packages/events/agents.py) | 16 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/events-0cd81619/agents-152efa34/description.md) |
| [packages/events/canonical/__init__.py](../../packages/events/canonical/__init__.py) | 55 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/events-0cd81619/canonical-31b3e266/package-init-4ff30c1c/description.md) |
| [packages/events/canonical/codec.py](../../packages/events/canonical/codec.py) | 162 | 9 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/events-0cd81619/canonical-31b3e266/codec-26634548/description.md) |
| [packages/events/canonical/v1.py](../../packages/events/canonical/v1.py) | 453 | 19 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/events-0cd81619/canonical-31b3e266/v1-815e2d15/description.md) |
| [packages/events/envelope.py](../../packages/events/envelope.py) | 71 | 3 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/events-0cd81619/envelope-c7d9a2f5/description.md) |
| [packages/events/validation.py](../../packages/events/validation.py) | 196 | 9 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/events-0cd81619/validation-f7b5a16d/description.md) |
| [packages/kafka/__init__.py](../../packages/kafka/__init__.py) | 92 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/package-init-8341ccde/description.md) |
| [packages/kafka/admin.py](../../packages/kafka/admin.py) | 114 | 6 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/admin-667248ba/description.md) |
| [packages/kafka/batch_consumer.py](../../packages/kafka/batch_consumer.py) | 345 | 4 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/batch-consumer-a97fb84d/description.md) |
| [packages/kafka/clients.py](../../packages/kafka/clients.py) | 104 | 5 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/clients-4bce1c35/description.md) |
| [packages/kafka/consumer.py](../../packages/kafka/consumer.py) | 437 | 8 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/consumer-d43e66eb/description.md) |
| [packages/kafka/dead_letter.py](../../packages/kafka/dead_letter.py) | 192 | 5 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/dead-letter-7a6d7962/description.md) |
| [packages/kafka/errors.py](../../packages/kafka/errors.py) | 37 | 6 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/errors-34a5479d/description.md) |
| [packages/kafka/producer.py](../../packages/kafka/producer.py) | 279 | 5 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/producer-d22266ba/description.md) |
| [packages/kafka/rebalance.py](../../packages/kafka/rebalance.py) | 42 | 2 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/rebalance-6fa2f292/description.md) |
| [packages/kafka/retry.py](../../packages/kafka/retry.py) | 112 | 4 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/retry-995406f3/description.md) |
| [packages/kafka/serialization.py](../../packages/kafka/serialization.py) | 98 | 5 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/serialization-3583f2f3/description.md) |
| [packages/kafka/topics.py](../../packages/kafka/topics.py) | 100 | 4 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/kafka-d55bda7d/topics-d63096e3/description.md) |
| [packages/observability/__init__.py](../../packages/observability/__init__.py) | 59 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/observability-91365313/package-init-fbb8f2a2/description.md) |
| [packages/observability/asgi.py](../../packages/observability/asgi.py) | 160 | 4 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/observability-91365313/asgi-753996c9/description.md) |
| [packages/observability/context.py](../../packages/observability/context.py) | 131 | 10 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/observability-91365313/context-6f68312b/description.md) |
| [packages/observability/formatting.py](../../packages/observability/formatting.py) | 86 | 2 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/observability-91365313/formatting-5d062e9d/description.md) |
| [packages/observability/health_server.py](../../packages/observability/health_server.py) | 149 | 3 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/observability-91365313/health-server-befbfbc6/description.md) |
| [packages/observability/logging_config.py](../../packages/observability/logging_config.py) | 38 | 2 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/observability-91365313/logging-config-d0f1858d/description.md) |
| [packages/observability/metrics.py](../../packages/observability/metrics.py) | 74 | 3 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/observability-91365313/metrics-8df564f8/description.md) |
| [packages/observability/redaction.py](../../packages/observability/redaction.py) | 130 | 3 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/observability-91365313/redaction-3c2fa5d1/description.md) |
| [packages/redis/__init__.py](../../packages/redis/__init__.py) | 21 | 0 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/redis-05a10ae7/package-init-059654ce/description.md) |
| [packages/redis/client.py](../../packages/redis/client.py) | 280 | 6 | [تفاصيل](../../.omm/source-atlas/packages-067ef08c/redis-05a10ae7/client-5457bef5/description.md) |
| [scripts/generate_architecture.py](../../scripts/generate_architecture.py) | 567 | 12 | [تفاصيل](../../.omm/source-atlas/scripts-4590d965/generate-architecture-b9530333/description.md) |
| [scripts/generate_event_schemas.py](../../scripts/generate_event_schemas.py) | 40 | 3 | [تفاصيل](../../.omm/source-atlas/scripts-4590d965/generate-event-schemas-9f444b53/description.md) |
| [scripts/kafka_create_topics.py](../../scripts/kafka_create_topics.py) | 48 | 1 | [تفاصيل](../../.omm/source-atlas/scripts-4590d965/kafka-create-topics-13862aea/description.md) |
| [scripts/lab_phase1.py](../../scripts/lab_phase1.py) | 372 | 18 | [تفاصيل](../../.omm/source-atlas/scripts-4590d965/lab-phase1-ac543914/description.md) |
| [tests/e2e/conftest.py](../../tests/e2e/conftest.py) | 16 | 0 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/e2e-b69b3b31/conftest-23847a58/description.md) |
| [tests/e2e/phase1/__init__.py](../../tests/e2e/phase1/__init__.py) | 7 | 0 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/e2e-b69b3b31/phase1-be5ff7ae/package-init-cbe46e95/description.md) |
| [tests/e2e/phase1/__main__.py](../../tests/e2e/phase1/__main__.py) | 77 | 2 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/e2e-b69b3b31/phase1-be5ff7ae/module-main-d405d2a3/description.md) |
| [tests/e2e/phase1/generator.py](../../tests/e2e/phase1/generator.py) | 248 | 6 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/e2e-b69b3b31/phase1-be5ff7ae/generator-242b9620/description.md) |
| [tests/e2e/phase1/infrastructure.py](../../tests/e2e/phase1/infrastructure.py) | 443 | 9 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/e2e-b69b3b31/phase1-be5ff7ae/infrastructure-5f6c1c2d/description.md) |
| [tests/e2e/phase1/ledger.py](../../tests/e2e/phase1/ledger.py) | 195 | 9 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/e2e-b69b3b31/phase1-be5ff7ae/ledger-ecd5cf68/description.md) |
| [tests/e2e/phase1/report.py](../../tests/e2e/phase1/report.py) | 177 | 5 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/e2e-b69b3b31/phase1-be5ff7ae/report-1acdaf75/description.md) |
| [tests/e2e/phase1/verification.py](../../tests/e2e/phase1/verification.py) | 841 | 4 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/e2e-b69b3b31/phase1-be5ff7ae/verification-10d86c65/description.md) |
| [tests/e2e/test_phase1_pipeline.py](../../tests/e2e/test_phase1_pipeline.py) | 54 | 2 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/e2e-b69b3b31/test-phase1-pipeline-08c191c1/description.md) |
| [tests/integration/api/conftest.py](../../tests/integration/api/conftest.py) | 46 | 2 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/api-bb0ac375/conftest-b85e1bda/description.md) |
| [tests/integration/api/helpers.py](../../tests/integration/api/helpers.py) | 4 | 0 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/api-bb0ac375/helpers-af00fac6/description.md) |
| [tests/integration/api/test_ingestion.py](../../tests/integration/api/test_ingestion.py) | 73 | 3 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/api-bb0ac375/test-ingestion-0167119d/description.md) |
| [tests/integration/database/conftest.py](../../tests/integration/database/conftest.py) | 75 | 5 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/database-2841bd76/conftest-3ab29976/description.md) |
| [tests/integration/database/test_agent_registry.py](../../tests/integration/database/test_agent_registry.py) | 147 | 9 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/database-2841bd76/test-agent-registry-03e98a07/description.md) |
| [tests/integration/database/test_connectivity.py](../../tests/integration/database/test_connectivity.py) | 127 | 12 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/database-2841bd76/test-connectivity-08e38680/description.md) |
| [tests/integration/database/test_event_pagination.py](../../tests/integration/database/test_event_pagination.py) | 105 | 6 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/database-2841bd76/test-event-pagination-aece641d/description.md) |
| [tests/integration/database/test_migrations.py](../../tests/integration/database/test_migrations.py) | 59 | 2 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/database-2841bd76/test-migrations-abefe0df/description.md) |
| [tests/integration/database/test_security_events.py](../../tests/integration/database/test_security_events.py) | 341 | 21 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/database-2841bd76/test-security-events-2b3430ab/description.md) |
| [tests/integration/database/test_supabase_roles.py](../../tests/integration/database/test_supabase_roles.py) | 94 | 4 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/database-2841bd76/test-supabase-roles-baaae0be/description.md) |
| [tests/integration/kafka/conftest.py](../../tests/integration/kafka/conftest.py) | 51 | 4 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/kafka-6a7e753c/conftest-6684f43a/description.md) |
| [tests/integration/kafka/helpers.py](../../tests/integration/kafka/helpers.py) | 142 | 5 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/kafka-6a7e753c/helpers-82d61e30/description.md) |
| [tests/integration/kafka/test_caught_up.py](../../tests/integration/kafka/test_caught_up.py) | 65 | 1 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/kafka-6a7e753c/test-caught-up-5af1c17a/description.md) |
| [tests/integration/kafka/test_kafka.py](../../tests/integration/kafka/test_kafka.py) | 193 | 8 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/kafka-6a7e753c/test-kafka-29182893/description.md) |
| [tests/integration/normalizer/conftest.py](../../tests/integration/normalizer/conftest.py) | 22 | 0 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/normalizer-9d20743d/conftest-f5801a0a/description.md) |
| [tests/integration/normalizer/test_normalizer.py](../../tests/integration/normalizer/test_normalizer.py) | 346 | 11 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/normalizer-9d20743d/test-normalizer-07e37a5c/description.md) |
| [tests/integration/redis/conftest.py](../../tests/integration/redis/conftest.py) | 47 | 2 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/redis-3036b35d/conftest-101f847d/description.md) |
| [tests/integration/redis/test_redis.py](../../tests/integration/redis/test_redis.py) | 177 | 12 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/integration-343940c5/redis-3036b35d/test-redis-8b665f4b/description.md) |
| [tests/services.py](../../tests/services.py) | 29 | 2 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/services-ffeea8e0/description.md) |
| [tests/unit/agent/fakes.py](../../tests/unit/agent/fakes.py) | 157 | 10 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/fakes-407455ab/description.md) |
| [tests/unit/agent/test_agent.py](../../tests/unit/agent/test_agent.py) | 299 | 18 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/test-agent-aaac218b/description.md) |
| [tests/unit/agent/test_batcher.py](../../tests/unit/agent/test_batcher.py) | 255 | 16 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/test-batcher-cc3ff5a5/description.md) |
| [tests/unit/agent/test_cli.py](../../tests/unit/agent/test_cli.py) | 83 | 7 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/test-cli-705e3784/description.md) |
| [tests/unit/agent/test_client.py](../../tests/unit/agent/test_client.py) | 184 | 12 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/test-client-89c6ad1f/description.md) |
| [tests/unit/agent/test_collector_settings.py](../../tests/unit/agent/test_collector_settings.py) | 125 | 10 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/test-collector-settings-e243467d/description.md) |
| [tests/unit/agent/test_collectors.py](../../tests/unit/agent/test_collectors.py) | 363 | 25 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/test-collectors-d93ee374/description.md) |
| [tests/unit/agent/test_contract.py](../../tests/unit/agent/test_contract.py) | 108 | 5 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/test-contract-00ed625e/description.md) |
| [tests/unit/agent/test_identity_and_backoff.py](../../tests/unit/agent/test_identity_and_backoff.py) | 114 | 9 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/test-identity-and-backof-85352e8c/description.md) |
| [tests/unit/agent/test_network_collectors.py](../../tests/unit/agent/test_network_collectors.py) | 444 | 27 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-1-7ac550d4/test-network-collectors-70a4eefe/description.md) |
| [tests/unit/agent/test_spool.py](../../tests/unit/agent/test_spool.py) | 177 | 15 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-2-8d43fc15/test-spool-47943cee/description.md) |
| [tests/unit/agent/test_spool_crypto.py](../../tests/unit/agent/test_spool_crypto.py) | 252 | 23 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-2-8d43fc15/test-spool-crypto-be8b169c/description.md) |
| [tests/unit/agent/test_syscall_collectors.py](../../tests/unit/agent/test_syscall_collectors.py) | 341 | 19 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-2-8d43fc15/test-syscall-collectors-ed44d89e/description.md) |
| [tests/unit/agent/test_syslog_collector.py](../../tests/unit/agent/test_syslog_collector.py) | 392 | 22 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-2-8d43fc15/test-syslog-collector-bb6abd98/description.md) |
| [tests/unit/agent/test_tail.py](../../tests/unit/agent/test_tail.py) | 102 | 7 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-2-8d43fc15/test-tail-34dc1683/description.md) |
| [tests/unit/agent/test_windows_collectors.py](../../tests/unit/agent/test_windows_collectors.py) | 436 | 33 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/agent-64fbc4d0/part-2-8d43fc15/test-windows-collectors-d728d3b8/description.md) |
| [tests/unit/api/fakes.py](../../tests/unit/api/fakes.py) | 74 | 3 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/fakes-34957850/description.md) |
| [tests/unit/api/test_app.py](../../tests/unit/api/test_app.py) | 97 | 7 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/test-app-92c5f90c/description.md) |
| [tests/unit/api/test_components.py](../../tests/unit/api/test_components.py) | 222 | 19 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/test-components-346a4a5d/description.md) |
| [tests/unit/api/test_errors.py](../../tests/unit/api/test_errors.py) | 27 | 2 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/test-errors-cb08f0f2/description.md) |
| [tests/unit/api/test_host_binding.py](../../tests/unit/api/test_host_binding.py) | 180 | 10 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/test-host-binding-b2a2178d/description.md) |
| [tests/unit/api/test_ingest_batch.py](../../tests/unit/api/test_ingest_batch.py) | 128 | 9 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/test-ingest-batch-46aca2bb/description.md) |
| [tests/unit/api/test_ingest_event.py](../../tests/unit/api/test_ingest_event.py) | 244 | 19 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/test-ingest-event-75081f6f/description.md) |
| [tests/unit/api/test_ingestion_validation.py](../../tests/unit/api/test_ingestion_validation.py) | 52 | 2 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/test-ingestion-validatio-74ad51a8/description.md) |
| [tests/unit/api/test_openapi.py](../../tests/unit/api/test_openapi.py) | 86 | 7 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/test-openapi-47847fad/description.md) |
| [tests/unit/api/test_resilience.py](../../tests/unit/api/test_resilience.py) | 264 | 14 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/api-20972ae4/test-resilience-fb40500d/description.md) |
| [tests/unit/config/conftest.py](../../tests/unit/config/conftest.py) | 65 | 4 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/config-e7750a3e/conftest-e818b281/description.md) |
| [tests/unit/config/test_documentation.py](../../tests/unit/config/test_documentation.py) | 49 | 5 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/config-e7750a3e/test-documentation-a1aee982/description.md) |
| [tests/unit/config/test_environments.py](../../tests/unit/config/test_environments.py) | 195 | 16 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/config-e7750a3e/test-environments-71519679/description.md) |
| [tests/unit/config/test_ingest_client_hosts.py](../../tests/unit/config/test_ingest_client_hosts.py) | 133 | 12 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/config-e7750a3e/test-ingest-client-hosts-937e329e/description.md) |
| [tests/unit/config/test_secret_safety.py](../../tests/unit/config/test_secret_safety.py) | 80 | 6 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/config-e7750a3e/test-secret-safety-e2bcb06b/description.md) |
| [tests/unit/config/test_sections.py](../../tests/unit/config/test_sections.py) | 542 | 45 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/config-e7750a3e/test-sections-2bcb7583/description.md) |
| [tests/unit/conftest.py](../../tests/unit/conftest.py) | 26 | 1 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/conftest-f4932572/description.md) |
| [tests/unit/database/conftest.py](../../tests/unit/database/conftest.py) | 34 | 2 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533/conftest-a53bf1c2/description.md) |
| [tests/unit/database/test_base.py](../../tests/unit/database/test_base.py) | 24 | 3 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533/test-base-e0cb0c06/description.md) |
| [tests/unit/database/test_database.py](../../tests/unit/database/test_database.py) | 96 | 8 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533/test-database-da54c16a/description.md) |
| [tests/unit/database/test_engine.py](../../tests/unit/database/test_engine.py) | 108 | 7 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533/test-engine-e1b16b82/description.md) |
| [tests/unit/database/test_ids.py](../../tests/unit/database/test_ids.py) | 33 | 4 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533/test-ids-3137afc1/description.md) |
| [tests/unit/database/test_models.py](../../tests/unit/database/test_models.py) | 117 | 8 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533/test-models-4722c263/description.md) |
| [tests/unit/database/test_repository.py](../../tests/unit/database/test_repository.py) | 83 | 10 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533/test-repository-d9addc04/description.md) |
| [tests/unit/database/test_schema_migration.py](../../tests/unit/database/test_schema_migration.py) | 126 | 11 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533/test-schema-migration-d5779b26/description.md) |
| [tests/unit/database/test_security_event_repository.py](../../tests/unit/database/test_security_event_repository.py) | 232 | 19 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/database-c3e35533/test-security-event-repo-6ed27e4f/description.md) |
| [tests/unit/events/canonical/samples.py](../../tests/unit/events/canonical/samples.py) | 94 | 5 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/events-eff6a9f6/canonical-c81e1287/samples-09b563f7/description.md) |
| [tests/unit/events/canonical/test_codec.py](../../tests/unit/events/canonical/test_codec.py) | 194 | 16 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/events-eff6a9f6/canonical-c81e1287/test-codec-c0ca3210/description.md) |
| [tests/unit/events/canonical/test_metadata.py](../../tests/unit/events/canonical/test_metadata.py) | 178 | 13 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/events-eff6a9f6/canonical-c81e1287/test-metadata-330d52f1/description.md) |
| [tests/unit/events/canonical/test_models.py](../../tests/unit/events/canonical/test_models.py) | 546 | 48 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/events-eff6a9f6/canonical-c81e1287/test-models-6ae6f5b3/description.md) |
| [tests/unit/events/canonical/test_schema_contract.py](../../tests/unit/events/canonical/test_schema_contract.py) | 60 | 4 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/events-eff6a9f6/canonical-c81e1287/test-schema-contract-0a910af9/description.md) |
| [tests/unit/events/test_envelope.py](../../tests/unit/events/test_envelope.py) | 136 | 13 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/events-eff6a9f6/test-envelope-841d6a18/description.md) |
| [tests/unit/kafka/fakes.py](../../tests/unit/kafka/fakes.py) | 173 | 10 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/fakes-ffa9e2f6/description.md) |
| [tests/unit/kafka/test_admin.py](../../tests/unit/kafka/test_admin.py) | 77 | 5 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/test-admin-f02ccbb5/description.md) |
| [tests/unit/kafka/test_batch_consumer.py](../../tests/unit/kafka/test_batch_consumer.py) | 335 | 21 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/test-batch-consumer-33002dfd/description.md) |
| [tests/unit/kafka/test_clients.py](../../tests/unit/kafka/test_clients.py) | 111 | 8 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/test-clients-c33a4869/description.md) |
| [tests/unit/kafka/test_consumer.py](../../tests/unit/kafka/test_consumer.py) | 378 | 22 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/test-consumer-34e53788/description.md) |
| [tests/unit/kafka/test_dead_letter.py](../../tests/unit/kafka/test_dead_letter.py) | 61 | 3 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/test-dead-letter-62217830/description.md) |
| [tests/unit/kafka/test_producer.py](../../tests/unit/kafka/test_producer.py) | 138 | 13 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/test-producer-235025c1/description.md) |
| [tests/unit/kafka/test_retry.py](../../tests/unit/kafka/test_retry.py) | 115 | 8 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/test-retry-1b2f3bc4/description.md) |
| [tests/unit/kafka/test_serialization.py](../../tests/unit/kafka/test_serialization.py) | 112 | 8 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/test-serialization-7f01441c/description.md) |
| [tests/unit/kafka/test_topics.py](../../tests/unit/kafka/test_topics.py) | 76 | 7 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/kafka-4c6c07bd/test-topics-76fc90a2/description.md) |
| [tests/unit/log_capture.py](../../tests/unit/log_capture.py) | 24 | 1 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/log-capture-33c3f54e/description.md) |
| [tests/unit/normalizer/fakes.py](../../tests/unit/normalizer/fakes.py) | 264 | 12 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/normalizer-c9a27128/fakes-426e04da/description.md) |
| [tests/unit/normalizer/test_components.py](../../tests/unit/normalizer/test_components.py) | 127 | 8 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/normalizer-c9a27128/test-components-e4d18b4e/description.md) |
| [tests/unit/normalizer/test_host_scope.py](../../tests/unit/normalizer/test_host_scope.py) | 63 | 5 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/normalizer-c9a27128/test-host-scope-d7dc2aa4/description.md) |
| [tests/unit/normalizer/test_normalization.py](../../tests/unit/normalizer/test_normalization.py) | 322 | 30 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/normalizer-c9a27128/test-normalization-1b837837/description.md) |
| [tests/unit/normalizer/test_pipeline.py](../../tests/unit/normalizer/test_pipeline.py) | 320 | 22 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/normalizer-c9a27128/test-pipeline-83961e3b/description.md) |
| [tests/unit/normalizer/test_remediation.py](../../tests/unit/normalizer/test_remediation.py) | 343 | 17 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/normalizer-c9a27128/test-remediation-cb0bef97/description.md) |
| [tests/unit/normalizer/test_service.py](../../tests/unit/normalizer/test_service.py) | 193 | 11 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/normalizer-c9a27128/test-service-e6d1b098/description.md) |
| [tests/unit/observability/test_asgi.py](../../tests/unit/observability/test_asgi.py) | 191 | 14 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/observability-8e1708d9/test-asgi-0b83258e/description.md) |
| [tests/unit/observability/test_context.py](../../tests/unit/observability/test_context.py) | 124 | 9 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/observability-8e1708d9/test-context-741737fe/description.md) |
| [tests/unit/observability/test_formatter.py](../../tests/unit/observability/test_formatter.py) | 138 | 9 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/observability-8e1708d9/test-formatter-80db5f70/description.md) |
| [tests/unit/observability/test_health_server.py](../../tests/unit/observability/test_health_server.py) | 100 | 12 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/observability-8e1708d9/test-health-server-af4d06c6/description.md) |
| [tests/unit/observability/test_log_extra_keys.py](../../tests/unit/observability/test_log_extra_keys.py) | 48 | 3 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/observability-8e1708d9/test-log-extra-keys-3ed6e334/description.md) |
| [tests/unit/observability/test_logging_config.py](../../tests/unit/observability/test_logging_config.py) | 68 | 5 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/observability-8e1708d9/test-logging-config-b43fbe03/description.md) |
| [tests/unit/observability/test_redaction.py](../../tests/unit/observability/test_redaction.py) | 148 | 8 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/observability-8e1708d9/test-redaction-64c2cf91/description.md) |
| [tests/unit/redis/fakes.py](../../tests/unit/redis/fakes.py) | 61 | 1 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/redis-9ba91979/fakes-fe675cba/description.md) |
| [tests/unit/redis/test_client.py](../../tests/unit/redis/test_client.py) | 110 | 12 | [تفاصيل](../../.omm/source-atlas/tests-6a62770c/unit-0abc9112/redis-9ba91979/test-client-a680f984/description.md) |

## فهرس موارد التشغيل والعقود

| الملف | الدور | التفاصيل |
|---|---|---|
| [.dockerignore](../../.dockerignore) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/dockerignore-a1f652e5/description.md) |
| [.env.example](../../.env.example) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/env-example-02976946/description.md) |
| [.gitattributes](../../.gitattributes) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/gitattributes-de6023f3/description.md) |
| [.gitignore](../../.gitignore) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/gitignore-ee93fa7b/description.md) |
| [Makefile](../../Makefile) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/makefile-ccab1800/description.md) |
| [alembic.ini](../../alembic.ini) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/alembic-ini-e1d53fee/description.md) |
| [database/schema-phase1.sql](../../database/schema-phase1.sql) | مخطط SQL وقيود وفهارس وصلاحيات | [تفاصيل](../../.omm/resource-atlas/database-eb10a308/schema-phase1-sql-8dfd5e2e/description.md) |
| [docker-compose.yml](../../docker-compose.yml) | تعريف إعدادات أو تشغيل | [تفاصيل](../../.omm/resource-atlas/docker-compose-yml-34273f16/description.md) |
| [infrastructure/auditd/adis.rules](../../infrastructure/auditd/adis.rules) | قواعد auditd للجمع | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/auditd-d93e62cb/adis-rules-92538b41/description.md) |
| [infrastructure/docker/.gitkeep](../../infrastructure/docker/.gitkeep) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/docker-61ce72ae/gitkeep-0d11db72/description.md) |
| [infrastructure/docker/Dockerfile](../../infrastructure/docker/Dockerfile) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/docker-61ce72ae/dockerfile-025b93e2/description.md) |
| [infrastructure/ebpf/adis-syscalls.bt](../../infrastructure/ebpf/adis-syscalls.bt) | برنامج bpftrace لتصدير القياس | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/ebpf-dde7606e/adis-syscalls-bt-15079569/description.md) |
| [infrastructure/goflow2/adis-mapping.yaml](../../infrastructure/goflow2/adis-mapping.yaml) | تعريف إعدادات أو تشغيل | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/goflow2-d6c33535/adis-mapping-yaml-49262fd1/description.md) |
| [infrastructure/grafana/provisioning/dashboards/adis.yml](../../infrastructure/grafana/provisioning/dashboards/adis.yml) | تعريف إعدادات أو تشغيل | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/grafana-34e45d0c/provisioning-0a2f3976/dashboards-b556bbcf/adis-yml-c61bbf8c/description.md) |
| [infrastructure/grafana/provisioning/dashboards/json/adis-pipeline.json](../../infrastructure/grafana/provisioning/dashboards/json/adis-pipeline.json) | إعدادات لوحة أو خدمة | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/grafana-34e45d0c/provisioning-0a2f3976/dashboards-b556bbcf/json-c3d44390/adis-pipeline-json-fdb6dacc/description.md) |
| [infrastructure/grafana/provisioning/datasources/prometheus.yml](../../infrastructure/grafana/provisioning/datasources/prometheus.yml) | تعريف إعدادات أو تشغيل | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/grafana-34e45d0c/provisioning-0a2f3976/datasources-04b8de3f/prometheus-yml-feb13d5f/description.md) |
| [infrastructure/kafka/.gitkeep](../../infrastructure/kafka/.gitkeep) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/kafka-6517170d/gitkeep-d13876a2/description.md) |
| [infrastructure/lab/compose.yaml](../../infrastructure/lab/compose.yaml) | تعريف إعدادات أو تشغيل | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/lab-b845cc81/compose-yaml-4daed40e/description.md) |
| [infrastructure/lab/ebpf.Dockerfile](../../infrastructure/lab/ebpf.Dockerfile) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/lab-b845cc81/ebpf-dockerfile-e65c2e94/description.md) |
| [infrastructure/lab/scripts/ssh-client.sh](../../infrastructure/lab/scripts/ssh-client.sh) | سكربت تشغيل مصدر المختبر | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/lab-b845cc81/scripts-1a0e19cd/ssh-client-sh-058689a6/description.md) |
| [infrastructure/lab/scripts/web-client.sh](../../infrastructure/lab/scripts/web-client.sh) | سكربت تشغيل مصدر المختبر | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/lab-b845cc81/scripts-1a0e19cd/web-client-sh-fd15e041/description.md) |
| [infrastructure/lab/sshd.Dockerfile](../../infrastructure/lab/sshd.Dockerfile) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/lab-b845cc81/sshd-dockerfile-c2bfa2a5/description.md) |
| [infrastructure/lab/sshd/adis-lab.conf](../../infrastructure/lab/sshd/adis-lab.conf) | إعداد خدمة ضمن المختبر | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/lab-b845cc81/sshd-541e4c2e/adis-lab-conf-11b85f58/description.md) |
| [infrastructure/lab/sshd/entrypoint.sh](../../infrastructure/lab/sshd/entrypoint.sh) | سكربت تشغيل مصدر المختبر | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/lab-b845cc81/sshd-541e4c2e/entrypoint-sh-67cdf16e/description.md) |
| [infrastructure/lab/sshd/forward.conf](../../infrastructure/lab/sshd/forward.conf) | إعداد خدمة ضمن المختبر | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/lab-b845cc81/sshd-541e4c2e/forward-conf-95ff0d26/description.md) |
| [infrastructure/lab/tools.Dockerfile](../../infrastructure/lab/tools.Dockerfile) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/lab-b845cc81/tools-dockerfile-3deb65af/description.md) |
| [infrastructure/prometheus/prometheus.yml](../../infrastructure/prometheus/prometheus.yml) | تعريف إعدادات أو تشغيل | [تفاصيل](../../.omm/resource-atlas/infrastructure-7fde840c/prometheus-798f64fc/prometheus-yml-8211b167/description.md) |
| [packages/database/migrations/script.py.mako](../../packages/database/migrations/script.py.mako) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/packages-3bd51173/database-fbf18393/migrations-e9a8c9de/script-py-mako-3955ddc1/description.md) |
| [packages/events/canonical/schemas/canonical-event-1.0.schema.json](../../packages/events/canonical/schemas/canonical-event-1.0.schema.json) | إعدادات لوحة أو خدمة | [تفاصيل](../../.omm/resource-atlas/packages-3bd51173/events-2bcd8f9b/canonical-ae2eee94/schemas-4baa448e/canonical-event-1-0-sche-e5179de5/description.md) |
| [pyproject.toml](../../pyproject.toml) | تعريف بناء أو إعداد أداة أو حاوية | [تفاصيل](../../.omm/resource-atlas/pyproject-toml-402ecdac/description.md) |
| [scripts/verify_architecture.mjs](../../scripts/verify_architecture.mjs) | التحقق من سلامة المخططات والفهرس | [تفاصيل](../../.omm/resource-atlas/scripts-ada86876/verify-architecture-mjs-989e0f54/description.md) |
| [scripts/view-architecture.ps1](../../scripts/view-architecture.ps1) | مشغل العارض المحلي على Windows | [تفاصيل](../../.omm/resource-atlas/scripts-ada86876/view-architecture-ps1-3fd392de/description.md) |
