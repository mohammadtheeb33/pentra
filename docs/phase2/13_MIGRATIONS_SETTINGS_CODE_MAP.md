# 13 — الهجرات والإعدادات وخريطة الكود

[← الفهرس](00_INDEX.md) · السابق: [12](12_ACCEPTANCE_STATUS_AND_DEBTS.md)

مرجع سريع لكل ما أضافته المرحلة الثانية في القاعدة والإعدادات والكود. كل ما هنا مأخوذ من وثائق المستودع؛ للتحقق
النهائي استعمل `alembic history` و`packages/config/sections.py`.

## 1. الهجرات (Alembic) بحسب الخطوة

| الهجرة | الخطوة | المحتوى |
|---|---|---|
| `8d71974ea3aa` | توليد الخصائص | جدول `feature_vectors` |
| `d8f7a6b5c4e3` (بعد `c29a471f0d62`) | 2.7 | `adis.anomaly_results` (+ trigger عدم التعديل، outbox، فهارس) |
| `26057945f6eb` | مواءمة المواصفة | `anomaly_results.detection_level` + CHECK مقابل الحمولة |
| `4d7e2a9c1b58` | 2.9 | نطاق الشبكة: `network_id` في المتجهات والنتائج والنماذج، `detection_mode`، ربط الـ agent، `detector_bundles`، `network_active_bundles`، `network_detection_events` |
| `7b2e9d4f6a31` | 2.10 | `feature_vectors.state_complete` و`ingest`، `feature_state_gaps` |
| `9e1c5a7b3d20` | 2.11 | الحوادث والأنشطة (`detection_incidents`، `detection_activities`، `detection_activity_members`) |
| `c4a8e2f61d97` | 2.12 | سبع أنواع مهام تحكم لدورة الكشف |
| `d81f3b6a2c45` | 2.13 | طبقة التهديدات المعروفة (عائلة `known_threat` وأعمدة الأهلية) |
| `a3f9c2e7b415` | 2.18 | الاحتفاظ (`retention_runs` وإعدادات `RETENTION_*`) |
| `b5d2e8f1c637` | 2.19 | `network_profiles.scope_mode`، `scope_entity`، فهرسا عناوين `security_events` |
| `c7e4a9d2f851` | 2.20 | `window_trigger`، الملفات اليومية للكيانات، لقطات الملفات |
| `e4b8d1f6a372` | 2.21 (جزء 2) | `detection_context_entries`، فجوات الحسّاس، صنفا الحوادث الجديدان |
| `f2c9a4e6b183` | 2.21-a | `network_profiles.range_roles`، `model_versions.scope_role`، `detector_bundle_roles` (+ `guard_detector_bundle_role`) |

**حالة النشر:** الهجرات من `4d7e2a9c1b58` إلى `d81f3b6a2c45` **طُبِّقت على قاعدة الاختبار المؤقتة فقط**؛ المستضاف (Supabase) ما زال عند
`b3d71c5e9f20` ويحتاج موافقتك. كل هجرة جُرّبت up ثم down إلى base ثم up على PostgreSQL العادي وصورة Supabase Postgres (حتى
`f2c9a4e6b183` في التشغيل الحي 2026-11-18).

## 2. الإعدادات الرئيسية (`packages/config/sections.py` و`.env.example`)

### fusion
| الإعداد | المعنى |
|---|---|
| `FUSION_ALGORITHM` | `weighted-mean-v2…v7` (الافتراضي v4) |
| `FUSION_MODE` | `strict` (افتراضي) أو `degraded` |
| `FUSION_CRITICAL_GATE` | `staged` أو `required` (بوابة critical) |
| `FUSION_DANGER_RULES`، `FUSION_WINDOW_DANGER_RULES` | قواعد danger للمتجهات وللنوافذ |
| `FUSION_INPUT` | `windows` لمسار النوافذ، وإلا لكل حدث |
| `FUSION_CONSUMER_GROUP` | مجموعة المستهلكين (مثل `adis-fusion-windows`) |
| `FUSION_INCIDENT_MERGE_GAP_SECONDS` (900)، `FUSION_ACTIVITY_MERGE_GAP_SECONDS` (600)، `FUSION_INCIDENT_MAX_DURATION_SECONDS` (86400) | الحوادث |
| `FUSION_SURGE_MAX_LEVEL` | سقف مستوى surge |
| `FUSION_CORROBORATION_K` (3)، `FUSION_CORROBORATION_N` (5)، `FUSION_CORROBORATION_HISTORY` | التعزيز |
| `FUSION_RISK_HALF_LIFE_HOURS`، `FUSION_RISK_CLASS_CAP`، `FUSION_RISK_MEDIUM`، `FUSION_RISK_HIGH`، `FUSION_RISK_SCALE_MAX` | الخطر المتراكم |
| `FUSION_CONTEXT_REFRESH_SECONDS` | تحديث إدخالات السياق |
| `FUSION_MAX_TRANSIENT_ATTEMPTS` (30)، `FUSION_SOURCE_COMMIT_TIMEOUT_SECONDS` (300) | الأعطال العابرة |
| `FUSION_HIGH_SCORE` (0.7) | عتبة أسباب المكوّن |
| `FUSION_NOVELTY_BASELINE_SHA256` | بصمة خط أساس الجِدّة المقبول |
| `FUSION_POLICY_REVISION` | مراجعة المشغّل لإصدار fusion |

### مستويات الكشف (`DETECTION_LEVEL_*`)
بدايات `low/medium/high/critical` (0.3/0.5/0.7/0.9)، `QUANTILE` (0.95)، `MARGIN`، `MAX_LOWER`، `MAX_RAISE`، `MAX_SAMPLES`، `HOST_HOURS`،
`HOST_HOUR_DAYS`، `MIN_HOST_SAMPLES`، `MIN_HOST_HOUR_SAMPLES`.

### دورة الكشف (`DETECTION_*`، 27 إعداداً في `DetectionLifecycleSettings`)
`DETECTION_UNSCOPED_POLICY` (`lab|reject`)، `DETECTION_NETWORK_CACHE_SECONDS`، `DETECTION_CRITICAL_GATE`، `DETECTION_AUTO_DEMOTE`،
`DETECTION_CALIBRATION_MIN_DAYS` (2)، `DETECTION_CALIBRATION_VECTOR_MARGIN` (0.5)، `DETECTION_CALIBRATION_MAX_INCOMPLETE_SHARE` (1%)،
`DETECTION_ROLE_MIN_ENTITIES`، `DETECTION_ROLE_MIN_VECTORS`، وميزانيات الحوادث (`DETECTION_INCIDENT_BUDGET_*`)، و`DETECTION_MAX_EXCLUDED_SHARE` (0.2).

### مولّد الخصائص
`FEATURE_GENERATOR_FEATURE_SET` (افتراضي `1.0`)، `FEATURE_GENERATOR_ALLOWED_LATENESS_SECONDS`، `FEATURE_GENERATOR_STATE_MAX_RECORDS` وأخواتها
(حدود الحالة الخمسة)، `FEATURE_GENERATOR_ENTITY_CADENCE` (`event|tick|both`)، `FEATURE_GENERATOR_ENTITY_TICK_SECONDS` (60)،
`FEATURE_GENERATOR_WINDOW_MAX_RECORDS` (10,000,000)، `FEATURE_GENERATOR_WINDOW_MAX_ENTITIES` (50,000)،
`FEATURE_GENERATOR_PROFILE_RETRY_SECONDS`.

### التهديدات المعروفة
`KNOWN_THREAT_FPR_MAX` (0.005)، `KNOWN_THREAT_MIN_CONFIRMED` (20)، `KNOWN_THREAT_MIN_TEST_CONFIRMED` (5)، `KNOWN_THREAT_MIN_ADDED_SHARE` (0.10)،
`KNOWN_SYNTHETIC_LABEL_WEIGHT` (0.5)، `KNOWN_WEAK_LABEL_WEIGHT` (0)، `KNOWN_PRESUMED_BENIGN_WEIGHT` (1).

### الاحتفاظ والحسّاس
`RETENTION_ENABLED` (false)، `RETENTION_DRY_RUN` (true)، `RETENTION_RAW_EVENTS_DAYS` (30)، `RETENTION_VECTORS_DAYS` (90)، `RETENTION_RESULTS_DAYS` (365)،
`RETENTION_BATCH_ROWS` (10,000)؛ `SENSOR_*` (صمت الحسّاس).

> أسماء الحقول في fusion (`fusion_input`، `corroboration_k/n/history`، `risk_*`، `critical_gate`، `surge_max_level`، `incident_*`، `window_danger_rules`،
> `context_refresh_seconds`) ومولّد الخصائص والاحتفاظ والتهديدات المعروفة ودورة الكشف (`detection_max_excluded_share`، `detection_incident_budget_*`،
> `role_min_*`، `auto_demote`، `calibration_*`) **مُتحقَّق من وجودها** في `packages/config/sections.py`. أما القيم الرقمية الافتراضية المذكورة فبعضها من
> الوثائق (لم أقرأها كلها من الكود)، و`SENSOR_*` ذُكر عموماً (`sensor_silent_seconds` موجود). تحقق من القيمة في `sections.py` قبل الاعتماد عليها.

## 3. أنواع مهام التحكم (`packages/control/contracts.py`)

من `JobKind` في الكود (مُتحقَّق منه). **مهام دورة الكشف السبع (2.12):** `train_network_detectors`، `calibrate_network_fusion`،
`activate_detector_bundle`، `start_detection_test`، `evaluate_detection_gates`، `set_detection_mode`، `monitor_detection`. ثم
`train_known_threat` (2.13)، `retention_run` (2.18)، `build_profiles` (2.20)، `manage_context_entry` (2.21)، `set_range_roles` (2.21-a).
وسابقاتها من الكونسول: `train_isolation_forest`، `train_autoencoder`، `learn_novelty_baseline`، `check_novelty_drift`، `activate_model`،
`retire_model`، `service_action`، `start_sensor`، `stop_sensor`. كلها بسبب مكتوب وتدقيق؛ مهام الشبكة (`NETWORK_JOBS`) يطلبها مشرف مساحة عملها،
و`retention_run` مهمة نظام.
**غير موجودة في الكود بعد** (مخطَّطة في 2.24–2.25): `set_network_ranges` و`draw_review_sample`.

## 4. خريطة الكود الرئيسية

### الحزم (`packages/`)
| المسار | المسؤولية |
|---|---|
| `features/catalog.py`، `windows.py`، `window_record.py`، `window_state.py`، `rolling.py`، `entity.py`، `biflow.py`، `profiles.py`، `ingest.py`، `roles.py`، `classify.py`، `signature.py` | الخصائص بكل مجموعاتها والحالة والملفات اليومية والأدوار |
| `fusion/engine.py`، `policy.py`، `contracts.py`، `levels.py`، `history.py`، `danger.py`، `novelty.py`، `network.py`، `incidents.py`، `calibration.py`، `known.py`، `corroboration.py`، `context.py`، `storage.py` | الدمج بكل إصداراته |
| `statistical/` (بما فيه `seasonal.py`)، `detection/`، `autoencoder/` | الكواشف |
| `known_threat/`، `supervised/` | طبقة التهديدات المعروفة وXGBoost |
| `model_registry/` (بما فيه `bundles.py`) | السجل والحزم |
| `detection_lifecycle/` (`split.py`، `clean.py`، `gates.py`، `service.py`، `monitor.py`، `store.py`) | دورة التعلّم |
| `calibration/rare_events.py` | حدود بواسون ومعدلات الحوادث النادرة |
| `workspaces/networks.py` | حل هوية الشبكة من الـ agent |
| `database/retention.py`، `database/profiles.py`، `database/repositories/*` | القاعدة |
| `control/` | العقود والمهام |

### التطبيقات (`apps/`)
`feature_generator/` (المولّد)، `detector/` (`fusion.py`، `network_detectors.py`، الكواشف)، `control_worker/`، `operator_api/`
(`detection.py`، `control.py`)، `immune_engine/` (يقبل `detector.anomaly_fused` v1–v3).

### التدريب والتقييم (`ml/`)
| المسار | المسؤولية |
|---|---|
| `ml/training/network_detectors.py`، `role_detectors.py`، `network_calibration.py`، `fusion_calibration.py`، `novelty_baseline.py`، `known_threat.py`، `network_lifecycle.py` | التدريب والمعايرة |
| `ml/evaluation/acceptance/` | FPR الطبقي، Wilson العنقودي، تجميد التصميم، `fpr.draw` |
| `ml/evaluation/level3/` (مجمَّد) | مسار المستوى 3 (الملحق ز) |
| `ml/evaluation/level3e/` | مسار الكيانات (الملحق ح) |
| `ml/evaluation/detection/` | `windows.py`، `windows_v5.py`، `zero_day.py`، `supervised.py`، `real_network.py`، `incidents.py`، `novelty_lab.py`، `weights.py`، `portable.py`، `lab.py` |
| `ml/evaluation/contamination/` | تجربة تلوّث التدريب (بلا نتائج مسجَّلة) |
| `ml/experiments/` | تقارير: `design_freeze_20261114`، `level3_*`، `level3e_*`، `load_20261114`، `weights_20261114`، `portable_20261114`، `sensor_cost_20261117`، `real_network_20261027`، `supervised_20261027` |

### الاختبارات (`tests/`)
`unit/features`، `unit/feature_generator`، `unit/fusion`، `unit/statistical`، `unit/detector`، `unit/training`، `unit/detection_lifecycle`،
`unit/level3`، `unit/level3e`، `unit/contamination`، `unit/control`، `unit/response`؛ `integration/database`، `integration/detector`،
`integration/response_engine`؛ `e2e/test_phase2_latency.py`، `test_phase2_resilience.py`، `test_phase2_sensor_load.py`، `test_full_chain.py`.

### الوثائق ذات الصلة
`docs/FUSION.md`، `FEATURES.md`، `FEATURE_GENERATOR.md`، `MODEL_REGISTRY.md`، `CONTROL_PLANE.md`، `CAMPUS_DEPLOYMENT.md`،
`UNIVERSITY_PILOT.md`، `STATISTICAL_DETECTOR.md`، `ISOLATION_FOREST.md`، `AUTOENCODER.md`، `ARCHITECTURE.md` (OD-40 … OD-56)،
`DATA_MODEL.md`، `IMPLEMENTATION_STATUS.md`، `PHASE2_DEVELOPMENT_PLAN.md`، `PHASE2_DEV_PREREGISTRATION.md`، `PHASE2_UNIVERSITY_PLAN.md`،
`PHASE2_DEVELOPMENT_REPORT_AR.md`.

## 5. قرارات التصميم المفتوحة (OD) المتعلقة بالمرحلة

| القرار | الموضوع |
|---|---|
| OD-24…28 | الخصائص والمولّد (التسرّب، الحالة، الأحداث المتأخرة) |
| OD-40 | مواءمة المواصفة (المستويات والعتبات الديناميكية) |
| OD-41 | معالجة الشبكة الحقيقية (danger وXGBoost) |
| OD-42 | النطاق `(network_id, host_id)` وهوية الشبكة |
| OD-43 | المعايرة المشتركة وهوية v6 |
| OD-44 | الحوادث |
| OD-45 | معالجة الدفعة |
| OD-46 | ضمّ التهديدات في Phase 3 |
| OD-47 | دورة التعلّم كمهام تحكم |
| OD-50 | نطاق الكيان |
| OD-51 | fusion v7 |
| OD-52 | النوافذ والخصائص 5.0 |
| OD-53 | fusion النوافذ وإدخالات السياق وفجوات الحسّاس |
| OD-54 | نماذج الأدوار |
| OD-55 | الأداء والموثوقية (جزء خارج الخط) |
| OD-56 | بروتوكول التقييم (الملحق ح) |
| OD-15 | الاحتفاظ (OD-38: ما تشير إليه حادثة لا يُحذف) |
