# خطة UI/UX: إعادة هيكلة لوحة ADIS حول «رحلة تركيب الشبكة»

## السياق (لماذا)

اللوحة الحالية تعمل وتغطي كل قدرات النظام، لكنها مبنية حول **مكوّنات النظام** (14 صفحة مسطّحة: Networks، Training، Lifecycle، Models، Operations…) وليس حول **ما يريد المستخدم إنجازه**. لتركيب النظام عند شركة اليوم يجب على الفنّي أن:

- يتنقّل بين 5 صفحات (Overview ← Networks ← Lifecycle ← Models ← Operations) دون مكان واحد يقول «أين وصلت».
- يختار بنفسه من 8 أزرار مهام متساوية في [lifecycle-panel.tsx](frontend/features/detection/lifecycle-panel.tsx)، ويكتب يدوياً رقم الحزمة (bundle id) ورقم الإصدار والتواريخ.
- يفهم مصطلحات مثل bundle، gates، shadow، CIDR، embargo.
- ينتظر فترات طويلة (≈11 يوم بيانات، يومان shadow، ≈19 يوم اختبار) دون عدّاد أو موعد متوقّع.
- يركّب الحسّاس البعيد من 4 أسطر نصّية مخفيّة تحت «Details» في [networks/page.tsx](frontend/app/(console)/networks/page.tsx).

**القرارات المعتمدة من المالك:** المستخدم الأساسي فنّي تركيب غير خبير أمنياً · واجهة فقط فوق الـAPI الحالي مع توثيق فجوات الخلفية · برومبت التصميم موجَّه لأداة تصميم بصري.

**النتيجة المطلوبة:** مسار واحد موجَّه «من صفر إلى حماية فعّالة» لكل شبكة، سؤال واحد في كل شاشة، وزر واحد «الخطوة التالية»، مع بقاء كل القدرات الحالية متاحة في «الوضع المتقدّم». لا تغيير على قواعد الأمان: كل تغيير يبقى مهمة مدقَّقة بسبب مكتوب، و`enforcing` يبقى خلف البوّابات، و`DRY_RUN` ظاهر دائماً.

---

## 1. رحلة التركيب عند شركة (المسار الجديد)

| # | المرحلة (بلغة الفنّي) | ما يحدث فعلياً (API موجود) | المدّة |
|---|---|---|---|
| 0 | **فحص الجاهزية** | `GET /control/overview` + `GET /status`: العامل متصل، الخدمات تعمل، Npcap، `DRY_RUN=true` | دقيقة |
| 1 | **الشركة والتفويض** | مساحة عمل للشركة (`POST /workspaces`) + اسم الشبكة + نطاقاتها + من وافق | دقيقتان |
| 2 | **من أين نقرأ الشبكة؟** | اختيار المصدر بسؤال بسيط + مكان الحسّاس (`POST /networks` أو `/networks/this-device`) | 3 دقائق |
| 3 | **التأكّد من وصول البيانات** | `start_sensor` ثم متابعة `GET /networks/{id}` حتى أوّل حدث | < دقيقة |
| 4 | **النظام يتعلّم شبكتك** | `data_collected` + `week_covered` من `GET /networks/{id}/detection` | ≈ 11 يوماً (لا يُطلب شيء) |
| 5 | **تدريب الكاشفات** | `train_network_detectors` ← `activate_detector_bundle` ← `set_detection_mode shadow` | ضغطة + دقائق |
| 6 | **المراقبة الصامتة والمعايرة** | يومان shadow ← `calibrate_network_fusion` ← تفعيل الحزمة المعايَرة | يومان + ضغطة |
| 7 | **فترة الاختبار** | `start_detection_test` ← `evaluate_detection_gates` | ≈ 19 يوماً |
| 8 | **الحماية الفعّالة** | `set_detection_mode enforcing` (بعد نجاح البوّابات) ← `monitor_detection` تلقائي | ضغطة |

المراحل 0–3 = **معالج التركيب** (جلسة واحدة ≈ 10 دقائق). المراحل 4–8 = **مسار الحماية** في صفحة الشبكة: خط زمني بخمس محطات (تعلّم · تدريب · مراقبة صامتة · اختبار · حماية) يطوي الخطوات التسع الحالية في [model.ts](frontend/features/detection/model.ts).

## 2. هيكل المعلومات الجديد

من 14 رابطاً مسطّحاً إلى 4 مجموعات، والشبكة هي محور التنقّل:

```
الرئيسية            ← «المطلوب منك الآن» + بطاقة لكل شبكة (مرحلتها، باقي كم يوم) + الوضع الأمني
الشبكات             ← قائمة + [إضافة شبكة = معالج التركيب]
  └ شبكة/{id}       ← تبويبات: المسار · الحسّاسات · الحوادث · النشاط · الإعدادات
التنبيهات           ← الحوادث + التهديدات (مدموجة)، الكشوفات، الأحداث الحيّة
الاستجابة           ← الاستجابات (موافقات) · الذاكرة المناعية
النظام (admin، مطويّ) ← النماذج · التدريب المتقدّم · التشغيل · الوكلاء · سجلّ التدقيق · الإعدادات
```

- `/lifecycle` و`/training` تبقيان كروابط (إعادة توجيه إلى تبويب «المسار» / «النظام ← التدريب المتقدّم») حتى لا تنكسر الروابط واختبارات e2e.
- شريط علوي ثابت: مساحة العمل ← الشبكة الحالية ← شارة الوضع (تعلّم/صامت/فعّال) ← شارة `DRY_RUN`.
- مفتاح **بسيط / متقدّم** (يُحفظ في localStorage): البسيط يخفي JSON والمعرّفات والمقاييس الخام.

## 3. مبادئ التجربة

1. **زر أساسي واحد لكل شاشة** («الخطوة التالية»)، والباقي ثانوي تحت «خيارات أخرى».
2. **لا كتابة لما يعرفه النظام:** رقم الإصدار (`suggestedVersion()`)، الحزمة (`lastBundle()`)، الفترة الزمنية، والسبب (قالب جاهز قابل للتعديل ≥10 أحرف) تُملأ مسبقاً؛ الحقول الخام داخل «متقدّم».
3. **الانتظار مرئيّ:** كل محطة انتظار تعرض شريط تقدّم + «باقي ≈ 6 أيام» + «لا يُطلب منك شيء الآن».
4. **لغة بشرية:** shadow = «مراقبة صامتة»، bundle = «مجموعة الكاشفات»، gates = «اختبارات القبول»، enforcing = «حماية فعّالة»، CIDR = «نطاق عناوين الشبكة» مع مثال؛ والمصطلح الأصلي في تلميح.
5. **كل فشل له سبب وحلّ:** (العامل غير متصل، Npcap غير مثبّت، `BASELINE_NOT_REPRESENTATIVE`) ببطاقة «ما المشكلة · ماذا أفعل · أعد المحاولة».
6. **الأمان ظاهر لا مزعج:** تأكيد التفويض مرة واحدة في المعالج، وتأكيد أحمر فقط عند «حماية فعّالة» والإيقاف والأرشفة.

## 4. التنفيذ (واجهة فقط، بالترتيب)

**الحالة (2026-11-14):** م1 إلى م5 منجزة في الواجهة (التفاصيل في IMPLEMENTATION_STATUS).

الانحرافات عن الخطة:
- مجموعة «النظام» تظهر لكل الأدوار مطويّة (للقراءة فقط لغير المسؤول) بدل إخفائها، حتى لا يفقد المحلّل والمشاهد صلاحية القراءة.
- خيار «من هذا الحاسوب» في المعالج يستخدم `POST /networks` (لا `/networks/this-device`)، لأن الأخير يكتب ملاحظة تفويض ثابتة ويتجاهل ما كتبه الفنّي عمّن وافق.
- مدّة المراقبة الصامتة قبل المعايرة يقرؤها المتصفّح من `NEXT_PUBLIC_DETECTION_CALIBRATION_MIN_DAYS` (للتقدير فقط؛ الخادم يفرض قيمته). المدد في عمود «ماذا يحدث بعد ذلك» تقديرية من الإعدادات الافتراضية.
- قائمة «المطلوب منك الآن» والبطاقات تعرض أول 6 شبكات فقط، لحدّ اتصالات Supabase.

أين كل شيء:
| المرحلة | الملفات |
|---|---|
| م1 الهيكل | `components/shell.tsx`، `features/networks/{network-context,network-bar,network-card}.tsx`، `lib/network-store.ts`، `app/(console)/networks/[id]` |
| م2 المعالج | `app/(console)/setup/page.tsx`، `features/setup/{readiness,verify}.tsx`، `NetworkWizard` يقبل `initial` |
| م3 المسار | `features/detection/model.ts` (`stations`، `nextMove`، `daysLeft`)، `features/detection/journey.tsx` |
| م4 الرئيسية | `features/home/attention.tsx`، `app/(console)/page.tsx` |
| م5 اللغة | `lib/view-mode.tsx` (بسيط/متقدّم)، المسرد في `journey.tsx`، النصوص العربية، رحلتا e2e جديدتان |

**م1 — الهيكل والتنقّل**
- [shell.tsx](frontend/components/shell.tsx): مجموعات التنقّل الجديدة، مجموعة «النظام» مطويّة وتظهر للـadmin، الشريط العلوي بسياق الشبكة.
- جديد `frontend/features/networks/network-context.tsx` على نمط [workspace-store.ts](frontend/lib/workspace-store.ts) (الشبكة الحالية).
- مسارات جديدة: `app/(console)/networks/[id]/page.tsx` (تبويبات)، `app/(console)/setup/page.tsx`.

**م2 — معالج التركيب `/setup`**
- يعيد استخدام `ConnectThisDevice` ([connect-device.tsx](frontend/features/control/connect-device.tsx))، حقول ومصادر `NetworkWizard` و`SOURCES` ([network-wizard.tsx](frontend/features/control/network-wizard.tsx))، و[worker-strip.tsx](frontend/features/control/worker-strip.tsx).
- جديد: خطوة الفحص المسبق، سؤال «كيف شكل شبكتك؟» الذي يرشّح المصدر، وشاشة التحقّق الحيّ (مكوّن `Steps` الموجود في connect-device يُعمَّم لكل المصادر)، وبطاقة تركيب الحسّاس البعيد كخطوات مرقّمة مع نسخ الأوامر وتنزيل `.env`.

**م3 — مسار الحماية (تبويب «المسار»)**
- تفكيك [lifecycle-panel.tsx](frontend/features/detection/lifecycle-panel.tsx) إلى: `JourneyTimeline` (5 محطات)، `StageCard`، `NextStepSheet` (يحلّ محل نموذج `ReasonDialog` الخام بقيم مملوءة)، مع إبقاء `Coverage` والبوّابات واليوميّة.
- [model.ts](frontend/features/detection/model.ts): إضافة `stages(state)` (طيّ 9 خطوات في 5 محطات)، `primaryAction(state)` (المهمة التالية الوحيدة)، `eta(state)` (من `detail.days/needed` وخطة الاختبار) + اختبارات Vitest في [model.test.ts](frontend/features/detection/model.test.ts). `availableActions` تبقى لقائمة «خيارات أخرى».
- [incidents.tsx](frontend/features/detection/incidents.tsx) ينتقل إلى تبويب «الحوادث».

**م4 — الرئيسية**
- [app/(console)/page.tsx](frontend/app/(console)/page.tsx): قسم «المطلوب منك الآن» (مشتق من `primaryAction` لكل شبكة + المهام الفاشلة + الاستجابات المعلّقة)، بطاقات الشبكات، ثم الوضع الأمني والمخططات الحالية. مراعاة حدّ 15 اتصالاً لـSupabase: استعلام واحد لكل شبكة بتحديث 30 ث، بلا تفريع.

**م5 — اللغة والتوثيق والاختبارات**
- مفتاح بسيط/متقدّم، مسرد المصطلحات، نصوص [messages-ar.ts](frontend/lib/messages-ar.ts) و[i18n-keys.ts](frontend/lib/i18n-keys.ts)، أنماط في [control.css](frontend/app/control.css).
- تحديث [console.spec.ts](frontend/e2e/console.spec.ts) + رحلة e2e جديدة للمعالج.
- توثيق: `docs/CONSOLE_UX.md` (جديد)، [CONTROL_PLANE.md](docs/CONTROL_PLANE.md)، [IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md).

**فجوات خلفية تُوثَّق ولا تُنفَّذ الآن** (في IMPLEMENTATION_STATUS «Known gaps»):
رمز تسجيل لكل شبكة للحسّاس البعيد · حزمة/أمر تثبيت واحد للحسّاس · نقطة `setup-status` مجمّعة لكل شبكة · اختبار اتصال NetFlow/Syslog («استلمنا N رسالة من X») · إشعار عند جاهزية المرحلة التالية · «تنفيذ المرحلة» كمهمة مركّبة واحدة (تدريب+تفعيل+shadow).

## 5. التحقّق

1. `scripts\run_local_dashboard_demo.ps1 -Database configured -Role admin -ControlWorker` ثم في متصفّح اللوحة: مساحة عمل فارغة ← `/setup` حتى «البيانات تصل» ← صفحة الشبكة تعرض المحطة 1 مع العدّاد.
2. شبكة في كل وضع (learning / shadow / enforcing): الزر الأساسي يطابق `primaryAction` والخادم يقبل المهمة بالقيم المملوءة.
3. دور غير admin: لا أزرار تغيير، ومجموعة «النظام» مخفيّة.
4. العربية RTL + الإنجليزية، داكن + فاتح، عرض 375px.
5. frontend typecheck + lint + Vitest + Playwright كلها خضراء؛ الروابط القديمة `/lifecycle` و`/training` تعمل.

---

## 6. برومبت التصميم الكامل (انسخه كما هو إلى أداة التصميم)

```text
ROLE
You are a senior product designer for B2B security software. Design a complete,
high-fidelity, bilingual (Arabic RTL first, English LTR second) web console for
"ADIS — Adaptive Digital Immune System", a defensive network-security platform that
learns what is normal for a company's network and alerts on deviations.

THE PROBLEM TO SOLVE
Today the console is organised around internal components (models, training,
lifecycle, operations). Installing ADIS at a company forces a technician to jump
between five pages, choose among eight equal-looking job buttons, and type internal
ids by hand. Redesign it around ONE guided journey per network, from "nothing
installed" to "active protection", that a non-security IT technician can complete
and track without training. Every existing capability must still be reachable in an
"Advanced" mode.

PRIMARY USER
Installer / IT technician at a small or mid-size company. Knows Wi-Fi, routers and
Windows; does NOT know ML or SOC vocabulary. Works in Arabic. Visits the console for
10 minutes on day one, then a few minutes every several days for about a month.
Secondary users: security analyst (reviews incidents daily), platform admin
(models, services, audit).

DESIGN PRINCIPLES
1. One question per screen, one primary button per screen ("Next step").
2. Never ask the user to type what the system already knows; prefill and let them
   confirm. Raw parameters live in a collapsed "Advanced" section.
3. Waiting is a visible state: progress bar, "about 6 days left", and the sentence
   "Nothing is needed from you right now".
4. Plain language first, technical term in a tooltip:
   shadow -> "Silent monitoring"; detector bundle -> "Detector set";
   gates -> "Acceptance checks"; enforcing -> "Active protection";
   CIDR -> "Network address range (e.g. 192.168.1.0/24)".
5. Every failure card has three parts: what happened, what to do, Retry.
6. Safety is always visible but calm: a persistent "Simulation mode (DRY_RUN)" chip;
   red confirmation only for turning on active protection, stopping a sensor, or
   archiving a network. Every change requires a short written reason (prefilled,
   editable) because all actions are audited.

INFORMATION ARCHITECTURE (left sidebar; right side in Arabic)
- Home
- Networks  ->  Network detail (tabs: Journey, Sensors, Incidents, Activity, Settings)
- Alerts    ->  Incidents & threats, Detections, Live events
- Response  ->  Response approvals, Immune memory
- System (admins only, collapsed by default) -> Models, Advanced training,
  Operations (services + job log), Agents, Audit log, Settings
Top bar: workspace switcher > current network switcher > protection-mode badge
(Learning / Silent / Active) > Simulation-mode chip > Simple/Advanced toggle >
language toggle > theme toggle > profile.

SCREENS TO DESIGN (desktop 1440 and mobile 375 for each; Arabic RTL as the main set)

A. SETUP WIZARD (full-page, 4 steps, stepper on top, Back/Next at bottom, a right
   rail "What happens next" summary)
   A0 Readiness check: checklist with live status rows — "ADIS helper is running on
      this computer", "Core services are running", "Packet capture driver (Npcap)
      installed", "Simulation mode is on". Each failing row expands into fix
      instructions with a copyable command and "Check again".
   A1 Company & permission: company/workspace name, network name (auto-slug),
      network address ranges (chips, auto-detected suggestion), "Who approved
      monitoring?" text, one consent checkbox.
   A2 "How do we read your network?": six large option cards with icon, one-line
      benefit, and "needs" line — This computer (recommended, auto-detected network
      card showing network range, router, this computer), Router/firewall flow
      export (NetFlow/IPFIX), Syslog from servers and devices, Windows event logs,
      Capture files, Log files. Then "Where does the sensor run?": On the ADIS
      computer (managed) / On another computer (download a config). Source-specific
      fields appear inline with smart defaults; advanced fields collapsed.
   A3 Live verification: three animated checkpoints — Network registered, Sensor
      started, First data received (with a small live events-per-minute sparkline).
      For a remote sensor show a numbered install card: download config, copy
      command, "Waiting for the sensor to call in…". Success state: big confirmation
      and one button "Open the network journey".

B. NETWORK DETAIL — JOURNEY TAB (the heart of the product)
   Header: network name, source icon, sensor health dot, protection-mode badge.
   A horizontal 5-station timeline (vertical on mobile):
     1 Learning your network   (~11 days; collects data, must see every hour of the week)
     2 Training detectors      (one click, minutes)
     3 Silent monitoring       (2+ days, then one-click calibration)
     4 Acceptance test         (~19 days; three checks: medium, high, critical)
     5 Active protection
   Each station has states: done, in progress, waiting on you, waiting on time,
   blocked, not started. Below the timeline, ONE large "current station" card:
   plain explanation, progress bar with days elapsed / needed and expected date,
   and either the primary "Next step" button or "Nothing is needed from you".
   Supporting cards: weekly coverage heatmap (7 days x 24 hours, 5 intensity levels,
   with a caption "white cells = hours we have not seen yet"), current detector set
   (members listed in plain names), acceptance-check tiles (pending / passed /
   failed with "x of at most y incidents in z days"), and an activity journal.
   Also design: the "Next step" confirmation sheet (summary of what will happen,
   prefilled reason, collapsed Advanced parameters, Confirm); the blocked state
   "The learning data does not represent your network yet" with the exclusion
   report and guidance; an "Other actions" menu for experts.

C. NETWORK DETAIL — other tabs
   Sensors: sensor cards (running / stopped / exited), last seen, events last
   hour/day, start/stop, download config, collapsible log output.
   Incidents: list with severity, time, affected hosts; incident drawer with
   activities, evidence, and two verdict buttons "Real threat" / "Normal activity"
   (requires a short reason).
   Settings: address ranges, authorization record, archive network.

D. HOME
   - "Needs your attention" task list (max 5): e.g. "Office network is ready for
     training — Start", "Sensor stopped on Branch network — Restart",
     "2 responses await approval".
   - Network cards grid: name, mini 5-dot journey progress, "day 6 of 11", sensor
     health, incidents today.
   - Security posture banner (calm / watch / alert / no data), 5 KPI tiles, events
     over time area chart, detection-level distribution, recent incidents.
   - Empty state for a brand-new workspace: hero with three steps and one button
     "Set up your first network".

E. ALERTS: incidents & threats table with filters and saved views; threat
   investigation page with evidence timeline and a relationship graph; detections
   table with fused score bar and per-detector scores (Advanced); live events
   stream with pause.

F. RESPONSE: approval queue cards (recommended action, why, impact, "Simulated"
   label, Approve / Reject with reason); immune memory list of learned fingerprints.

G. SYSTEM (admin): model registry table with candidate/active/retired states;
   operations page with service tiles (start/stop/restart), helper (control worker)
   status, and a job log with live output; audit log; settings with members.

H. Global patterns: login, loading skeletons, empty states, error states,
   toast/inline notices, permission-denied state ("Only an administrator can…"),
   reason dialog, glossary popover.

COMPONENT LIBRARY TO DELIVER
App shell (sidebar, top bar), stepper, journey timeline + station card, task item,
network card, option card, checklist row, live checkpoint row, progress-with-ETA
bar, coverage heatmap, acceptance-check tile, mode badge, severity/level badges,
score bar, KPI tile, data table, drawer, confirmation sheet, reason field, code/
command block with copy, notice (info/warn/error/success), tabs, segmented control,
Simple/Advanced toggle. Show default, hover, focus, disabled, loading, error states.

VISUAL LANGUAGE
Calm, trustworthy, clinical — a "digital immune system", not a hacker dashboard.
Dark theme (default): background #090F1A, sidebar #0B1422, surface #111D2E,
raised surface #162438, border #26364A, text #E7EDF5, muted #8FA1B7, accent teal
#41D5C0. Light theme: background #F2F5F8, surface #FFFFFF, border #D8E1E8, text
#172334, accent #007F72. Status colours: calm green, watch amber, alert red, info
blue — always paired with an icon and label, never colour alone. 8px radius, 8pt
spacing grid, generous whitespace, 14px base text, large 20–28px headings in the
wizard. Typography: IBM Plex Sans Arabic for Arabic, Inter for Latin, a monospace
for addresses and ids. Icons: Lucide-style outline, mirrored where directional in
RTL. Numbers, IP addresses and code stay LTR inside RTL text.

ACCESSIBILITY & RESPONSIVE
WCAG 2.1 AA contrast, visible focus rings, 44px touch targets, full keyboard
flow in the wizard, charts with text summaries. Sidebar collapses to a drawer
under 1024px; timeline becomes vertical; tables become cards on mobile.

DELIVERABLES
1. User-flow diagram: first install at a company, from login to active protection.
2. High-fidelity screens A–H in Arabic RTL dark theme (primary), plus the wizard,
   Journey tab and Home in English LTR and in light theme.
3. Component library with states and design tokens.
4. A clickable prototype of: Setup wizard -> Journey tab -> "Next step" sheet ->
   Home with the task completed.
Use realistic content: company "شركة النور للتجارة", network "office-lan",
range 192.168.1.0/24, router 192.168.1.1, day 6 of 11 of learning.
```
