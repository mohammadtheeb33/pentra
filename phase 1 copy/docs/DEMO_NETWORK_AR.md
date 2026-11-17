# شبكة العرض الوهمية — المرحلة الأولى (الاستشعار والجمع والاستقبال)

شبكة شركة صغيرة كاملة تعمل على Docker. كل حزمة تمر فيها وكل سجل تكتبه خوادمها يُجمع عبر خط المرحلة الأولى
نفسه: Agent ← Ingestion API ← Kafka ← Normalizer ← PostgreSQL.
لا تحتوي على أي كشف أو تحليل؛ هذا من المراحل اللاحقة.

الملفات: `infrastructure/demo/` (الشبكة) و`scripts/demo_network.py` (التشغيل) و`tests/unit/demo/` (اختبارات الأمان والإعداد).

## مخطط الشبكة

```mermaid
flowchart LR
  subgraph office["شبكة المكاتب 10.66.10.0/24"]
    alice["ws-alice .11<br/>مستخدم عادي"]
    bob["ws-bob .12<br/>مستخدم عادي"]
    guest["ws-guest .66<br/>جهاز سلوكه مريب"]
  end
  subgraph servers["شبكة الخوادم 10.66.20.0/24"]
    dns["dns .53<br/>dnsmasq"]
    web["intranet .80<br/>nginx"]
    ssh["ssh .22<br/>OpenSSH + PAM"]
  end
  subgraph gw["gateway .254 (الموجّه ونقطة المراقبة)"]
    router["توجيه + PCAP + softflowd"]
    agent["ADIS Agent<br/>live capture + syslog"]
  end
  subgraph soc["شبكة SOC 10.66.99.0/24"]
    goflow["GoFlow2"]
    api["Ingestion API"]
    kafka["Kafka"]
    norm["Normalizer"]
    pg["PostgreSQL"]
    ui["Kafka UI / pgweb / Grafana"]
  end
  office <--> router <--> servers
  servers -- "syslog 5514" --> agent
  router -- "IPFIX" --> goflow -- "JSON" --> agent
  agent -- "HTTPS batch" --> api --> kafka --> norm --> pg
  kafka --> ui
  pg --> ui
```

| الجهاز | العنوان | ماذا يفعل |
|---|---|---|
| ws-alice، ws-bob | 10.66.10.11، 10.66.10.12 | استعلامات DNS، تصفح صفحات الإنترانت (بعضها غير موجود ← 404)، ping، جلسة SSH بالمفتاح كل بضع دورات |
| ws-guest | 10.66.10.66 | كل 90 ثانية: أسماء DNS عشوائية غير موجودة، فحص اتصال لمنافذ شائعة على خوادم المختبر، دخول SSH بحسابات غير موجودة وبمفتاح غير معروف، طلب مسارات مثل `/admin` و`/.env` |
| dns | 10.66.20.53 | DNS للنطاق `corp.lab` فقط، ويسجل كل استعلام في syslog |
| intranet | 10.66.20.80 | خادم ويب يرسل سجل الوصول والأخطاء عبر syslog |
| ssh | 10.66.20.22 | OpenSSH مع PAM، الحسابان alice وbob بالمفاتيح فقط، بلا كلمات مرور |
| gateway | .254 على الشبكات الثلاث | الموجّه الوحيد بين المكاتب والخوادم، وهو نقطة المراقبة |

## مصادر السجلات التي تُجمع

| المصدر في ADIS | من أين | مثال |
|---|---|---|
| `live_capture` / `network.flow` | التقاط حي على واجهة الخوادم في الموجّه | `10.66.10.11:39312 → 10.66.20.80:80 tcp` |
| `netflow` / `network.flow` | IPFIX من softflowd على واجهة المكاتب ← GoFlow2 | التدفقات نفسها كما يراها جهاز شبكة |
| `syslog` / `system.syslog` | nginx وdnsmasq وsshd | `GET /missing.html 404`، `query[A] intranet.corp.lab from 10.66.10.11` |
| `syslog` / `authentication.*` | sshd + PAM | دخول ناجح، `unknown_user`، `invalid_credentials`، بداية الجلسة ونهايتها |
| ملفات PCAP | tcpdump على الموجّه | `.adis-demo/captures/demo-*.pcap`، تُفتح في Wireshark، وتُستبدل بملف جديد كل 5 دقائق |

## المتطلبات

- Docker Desktop يعمل.
- Python 3.12 على `PATH`؛ السكربت يستخدم المكتبة القياسية فقط.
- اتصال بالإنترنت عند أول تشغيل فقط، لتنزيل الصور. بعدها تعمل الشبكة دون إنترنت.

## التشغيل

من مجلد `phase 1 copy`:

```powershell
python scripts/demo_network.py up
```

البناء الأول يستغرق بضع دقائق. بعدها تظهر الأحداث خلال نحو 30 ثانية.
الأسرار تُولد عشوائيًا مرة واحدة في `.adis-demo/demo.env`، وهو ملف مستثنى من git.

| الأداة | الرابط | الاستخدام في العرض |
|---|---|---|
| Kafka UI | http://127.0.0.1:18080 | Topics ← `system_logs` و`auth_events` و`network_flows` (الخام)، ثم `adis.security.events` (الموحّد)، و`adis.deadletter` (يجب أن يكون فارغًا) |
| pgweb | http://127.0.0.1:18081 | جدول `adis.security_events`، للقراءة فقط |
| Grafana | http://127.0.0.1:13000 | لوحة ADIS pipeline. المستخدم `admin`، وكلمة المرور `DEMO_GRAFANA_PASSWORD` في `.adis-demo/demo.env` |
| Prometheus | http://127.0.0.1:19090 | مقاييس API وNormalizer |

أوامر الطرفية:

```powershell
python scripts/demo_network.py watch      # جدول حي لأحدث الأحداث المخزنة (Ctrl+C للخروج)
python scripts/demo_network.py status     # الحاويات وعدد الأحداث لكل مصدر ونوع
python scripts/demo_network.py logs agent normalizer   # سجلات الخدمات بصيغة JSON
python scripts/demo_network.py captures   # ملفات PCAP
python scripts/demo_network.py report --out .adis-demo/report.json
python scripts/demo_network.py down       # إيقاف مع الاحتفاظ بالبيانات
python scripts/demo_network.py down --volumes   # إيقاف ومسح قاعدة البيانات وKafka
```

## سيناريو مقترح للعرض (10 دقائق تقريبًا)

1. **المخطط:** اعرض الجدول والمخطط أعلاه. كل شيء يمر عبر gateway، وAgent يعمل داخله.
2. **الحاويات:** `python scripts/demo_network.py status`، أو Docker Desktop ← Containers ← `adis-demo`.
3. **الجمع الحي:** `python scripts/demo_network.py watch`. تظهر تدفقات HTTP وDNS وICMP وSSH بعناوين الأجهزة الحقيقية،
   مع سجلات nginx وdnsmasq ونتائج الدخول `alice OK` و`root FAILED unknown_user`.
4. **حدث يدوي أمام الأستاذ:** في نافذة ثانية:
   ```powershell
   docker compose -p adis-demo exec ws-alice curl -s -H "Host: intranet.corp.lab" http://10.66.20.80/secret-page
   ```
   خلال ثوانٍ يظهر سطر nginx `GET /secret-page ... 404` في `watch`، ثم يظهر التدفق المقابل بعد انتهاء مهلة التدفق (15 ثانية).
5. **Kafka:** في Kafka UI، افتح `auth_events` ← Messages لترى الحدث الخام، ثم `adis.security.events` لترى الحدث الموحّد.
   هذا مسار المرحلة الأولى: خام ← تطبيع ← تخزين ونشر.
6. **قاعدة البيانات:** في pgweb ← Query، نفّذ الاستعلامات التالية.
7. **الحزم:** افتح ملف `.adis-demo/captures/demo-*.pcap` في Wireshark.
8. **العزل:** `docker compose -p adis-demo exec ws-guest nc -z -w 3 1.1.1.1 443` يفشل. الأجهزة الوهمية لا تصل إلى الإنترنت ولا إلى شبكة SOC.

### استعلامات جاهزة لـ pgweb

```sql
-- عدد الأحداث حسب المصدر والنوع
SELECT source_type, event_type, count(*) FROM adis.security_events GROUP BY 1, 2 ORDER BY 3 DESC;

-- محاولات الدخول وأسباب الفشل حسب الجهاز
SELECT host(src_ip) AS source, payload->>'username' AS username, payload->>'success' AS ok,
       payload->>'failure_reason' AS reason, count(*)
FROM adis.security_events WHERE payload->>'category' = 'authentication'
GROUP BY 1, 2, 3, 4 ORDER BY 1;

-- أكثر الأجهزة نشاطًا في الشبكة، وعدد المنافذ المختلفة التي اتصلت بها
SELECT host(src_ip) AS source, count(*) AS flows, count(DISTINCT dst_port) AS distinct_ports
FROM adis.security_events WHERE event_type = 'network.flow' GROUP BY 1 ORDER BY 2 DESC;

-- أحدث سجلات خادم الويب
SELECT timestamp, payload->'metadata'->>'message' AS line FROM adis.security_events
WHERE host_id = 'intranet' ORDER BY timestamp DESC LIMIT 20;
```

قيمة `distinct_ports` العالية للجهاز `10.66.10.66` تظهر في البيانات المجمعة فقط. ADIS في هذه المرحلة لا يصنفها هجومًا؛
الكشف من المرحلة الثانية.

## السلامة

- الأجهزة الوهمية لا تصل إلا إلى شبكتي المكاتب والخوادم. سياسة `FORWARD` في الموجّه `DROP`،
  ولا يُسمح إلا بالمرور بين `lan-office` و`lan-servers`. خادم DNS بلا upstream.
- سلوك `ws-guest` يستهدف خوادم المختبر الثلاثة فقط. لا يحاول استغلال أي ثغرة ولا يستخدم كلمات مرور.
- كل المنافذ المنشورة مقيدة بـ `127.0.0.1`. لا توجد حاوية `privileged` ولا حاوية تشارك شبكة المضيف.
- يعمل Agent بصلاحيتي `NET_RAW` و`NET_ADMIN` فقط. الالتقاط مصرح به صراحة ومحصور في الشبكتين `10.66.10.0/24` و`10.66.20.0/24`.
- مشروع Compose مستقل (`adis-demo`)، لا يستخدم `.env` الخاص بالتطوير ولا Supabase المستضاف.

## حل المشكلات

| العرض | السبب والحل |
|---|---|
| لا تظهر تدفقات `live_capture` | أُعيد إنشاء حاوية router فبقي Agent دون واجهات. شغّل `python scripts/demo_network.py up`؛ الأمر يكتشف ذلك ويعيد إنشاء Agent |
| تعارض في المنافذ | غيّر `DEMO_KAFKA_UI_PORT` أو `DEMO_PGWEB_PORT` أو `DEMO_GRAFANA_PORT` أو `DEMO_PROMETHEUS_PORT` أو `DEMO_API_PORT` في `.adis-demo/demo.env` |
| تعارض في الشبكة الفرعية 10.66.x | عدّل العناوين في `infrastructure/demo/` كلها؛ هي ثابتة عمدًا لتطابق قواعد الموجّه وإعداد Agent |
| تريد البدء من الصفر | `python scripts/demo_network.py down --volumes`، ثم `up` |

## نتيجة التحقق (2026-10-26، Docker Desktop 4.66.1)

بعد نحو 8 دقائق من التشغيل: 1278 حدثًا مخزنًا من 5 مضيفين (`live_capture` 188، `netflow` 469، `system.syslog` 566،
`authentication.*` 54، `agent_registered` 1)، و0 في `adis.deadletter`. أعداد Kafka الخام تطابق المخزّن.
الدخول الناجح جاء من 10.66.10.11 و10.66.10.12. الفشل جاء من 10.66.10.66 بالسببين `unknown_user` و`invalid_credentials`.
تأكدنا أن `ws-guest` لا يصل إلى 1.1.1.1 ولا إلى Kafka أو API في شبكة SOC. كُتب ملفا PCAP.
