import type { ControlJob, DetectionState, JobKind, LifecycleStep, LifecycleStepKey } from "@/types/operator";

/** What each lifecycle step means to the operator (English source text, translated by key). */
export const STEP_LABELS: Record<LifecycleStepKey, string> = {
  data_collected: "Enough data collected",
  week_covered: "Every hour of the week seen",
  bundle_active: "Detector bundle active",
  shadow: "Running in shadow",
  calibrated: "Detection calibrated",
  test_started: "TEST period started",
  gates_passed: "Medium and high gates passed",
  enforcing: "Enforcing",
  critical_verified: "Critical gate passed",
};

/** The first step not met yet: what the network needs next (null when every step is met). */
export function nextStep(steps: LifecycleStep[]): LifecycleStep | null {
  return steps.find(step => !step.met) ?? null;
}

/** 0-4 intensity of a weekday-hour cell, relative to the busiest cell (0: no data). */
export function coverageLevel(value: number, max: number): number {
  if (value <= 0 || max <= 0) return 0;
  return Math.min(4, Math.max(1, Math.ceil((value / max) * 4)));
}

/** The busiest weekday-hour cell. */
export function coverageMax(state: Pick<DetectionState, "data">): number {
  return Math.max(0, ...state.data.coverage.flat());
}

/** Which lifecycle jobs make sense now (the server refuses the rest anyway). */
export function availableActions(state: Pick<DetectionState, "mode" | "bundle" | "test" | "steps">): string[] {
  const met = new Set(state.steps.filter(step => step.met).map(step => step.key));
  const actions: string[] = [];
  if (met.has("data_collected")) actions.push("train_network_detectors");
  actions.push("activate_detector_bundle");
  if (state.bundle && state.mode !== "learning") actions.push("calibrate_network_fusion", "train_known_threat");
  if (state.bundle?.calibrated && state.mode !== "learning") actions.push("start_detection_test");
  if (state.test) actions.push("evaluate_detection_gates");
  actions.push("set_detection_mode");
  if (state.mode === "enforcing") actions.push("monitor_detection");
  return actions;
}

// ---------------------------------------------------------------------------------------
// The protection journey (UX milestone 3): the nine conditions as five stations, and the
// one move that advances a network now. The server still validates every request.
// ---------------------------------------------------------------------------------------

export type StationKey = "learning" | "training" | "silent" | "test" | "protection";
export type StationStatus = "done" | "current" | "upcoming";

/** The stations in order, with the conditions each one completes. */
export const STATIONS: { key: StationKey; label: string; body: string; steps: LifecycleStepKey[] }[] = [
  { key: "learning", label: "Learning your network", body: "ADIS collects your network's normal activity until it has seen every hour of the week.", steps: ["data_collected", "week_covered"] },
  { key: "training", label: "Training detectors", body: "The detectors learn what is normal for this network from the collected data.", steps: ["bundle_active", "shadow"] },
  { key: "silent", label: "Silent monitoring", body: "The detectors score every activity without raising alerts, then are calibrated on what they saw.", steps: ["calibrated"] },
  { key: "test", label: "Acceptance test", body: "A test period checks that alerts stay within the agreed budgets for medium, high and critical levels.", steps: ["test_started", "gates_passed"] },
  { key: "protection", label: "Active protection", body: "Detections raise alerts and responses; alert budgets keep being monitored.", steps: ["enforcing"] },
];

/** Each station done, current (the first one not done) or upcoming. */
export function stations(steps: LifecycleStep[]): { key: StationKey; status: StationStatus }[] {
  const met = new Set(steps.filter(step => step.met).map(step => step.key));
  let reached = false;
  return STATIONS.map(station => {
    if (!reached && station.steps.every(key => met.has(key))) return { key: station.key, status: "done" as const };
    const status: StationStatus = reached ? "upcoming" : "current";
    reached = true;
    return { key: station.key, status };
  });
}

/** The job kinds that move a network along its journey. */
export const JOURNEY_JOBS: JobKind[] = [
  "train_network_detectors", "activate_detector_bundle", "set_detection_mode", "calibrate_network_fusion",
  "start_detection_test", "evaluate_detection_gates", "train_known_threat", "monitor_detection",
];

const DAY = 86_400_000;

export type WaitReason = "collecting" | "covering" | "silent_days" | "test_days" | "job_running";

/** What the operator should do next for one network. */
export type Move =
  | { type: "wait"; reason: WaitReason; progress: number; remainingDays: number | null; job?: ControlJob }
  | { type: "act"; job: JobKind; params: Record<string, unknown>; reason: string; vars: Record<string, string>; danger?: boolean }
  | { type: "blocked"; job: ControlJob }
  | { type: "done" };

function clamp(value: number): number {
  return Math.min(1, Math.max(0, value));
}

function elapsedDays(from: string | null | undefined, now: Date): number {
  return from ? (now.getTime() - new Date(from).getTime()) / DAY : 0;
}

/** When the network entered its current silent-monitoring period (newest switch to shadow). */
export function shadowSince(state: Pick<DetectionState, "journal" | "bundle">): string | null {
  const entry = state.journal.find(item => item.action === "mode_changed" && item.to_mode === "shadow" && item.at);
  return entry?.at ?? state.bundle?.activated_at ?? null;
}

/** The newest bundle a succeeded job of this kind produced, unless it is already active. */
function producedBundle(jobs: ControlJob[], kind: JobKind, active: string | null): string | null {
  const job = jobs.find(item => item.kind === kind && item.status === "succeeded" && typeof item.result?.bundle_id === "string");
  const id = job?.result?.bundle_id;
  return typeof id === "string" && id !== active ? id : null;
}

/**
 * The single next move for a network: wait (with progress and the time left), request one
 * job (its parameters filled from what the console knows), resolve a failed job, or done.
 * `jobs` are this network's journey jobs, newest first; `version` names newly trained models.
 */
export function nextMove(state: DetectionState, jobs: ControlJob[], { now = new Date(), version, calibrationDays }: { now?: Date; version: string; calibrationDays: number }): Move {
  const vars = { network: state.network };
  const base = { network_id: state.network_id };
  const met = new Set(state.steps.filter(step => step.met).map(step => step.key));
  const detail = (key: LifecycleStepKey) => (state.steps.find(step => step.key === key)?.detail ?? {}) as Record<string, number>;
  const running = jobs.find(job => job.status === "queued" || job.status === "running");
  if (running) return { type: "wait", reason: "job_running", progress: 0, remainingDays: null, job: running };
  const failed = jobs[0]?.status === "failed" ? jobs[0] : undefined;
  const active = state.bundle?.id ?? null;

  // 1. Learning: enough days, and every weekday-hour seen.
  if (!met.has("data_collected")) {
    const { days = 0, needed = 0 } = detail("data_collected");
    return { type: "wait", reason: "collecting", progress: needed ? clamp(days / needed) : 0, remainingDays: Math.max(0, needed - days) };
  }
  if (!met.has("week_covered")) {
    const { covered = 0, needed = 168 } = detail("week_covered");
    return { type: "wait", reason: "covering", progress: clamp(covered / needed), remainingDays: null };
  }

  // 2. Training: train, activate the produced bundle, start silent monitoring.
  if (!met.has("bundle_active")) {
    const trained = producedBundle(jobs, "train_network_detectors", active);
    if (trained) return { type: "act", job: "activate_detector_bundle", params: { ...base, bundle_id: trained }, reason: "Activate the newly trained detectors of {network}", vars };
    if (failed?.kind === "train_network_detectors") return { type: "blocked", job: failed };
    return { type: "act", job: "train_network_detectors", params: { ...base, model_version: version, feature_set: "4.0", normal_hosts: [] }, reason: "Train the detectors of {network} on its collected normal activity", vars };
  }
  if (!met.has("shadow")) return { type: "act", job: "set_detection_mode", params: { ...base, mode: "shadow" }, reason: "Start silent monitoring of {network} with its trained detectors", vars };

  // 3. Silent monitoring for a few days, then calibration on what was scored.
  if (!met.has("calibrated")) {
    const calibrated = producedBundle(jobs, "calibrate_network_fusion", active);
    if (calibrated) return { type: "act", job: "activate_detector_bundle", params: { ...base, bundle_id: calibrated }, reason: "Activate the calibrated detectors of {network}", vars };
    if (failed?.kind === "calibrate_network_fusion") return { type: "blocked", job: failed };
    const since = shadowSince(state);
    const elapsed = elapsedDays(since, now);
    if (elapsed < calibrationDays) return { type: "wait", reason: "silent_days", progress: clamp(elapsed / calibrationDays), remainingDays: calibrationDays - elapsed };
    return { type: "act", job: "calibrate_network_fusion", params: { ...base, model_version: version, since: since ?? now.toISOString(), until: now.toISOString() }, reason: "Calibrate the detectors of {network} on its silent-monitoring results", vars };
  }

  // 4. Acceptance test: start it, wait for its looks, evaluate; a failed check starts the next attempt.
  if (!met.has("test_started")) {
    if (failed?.kind === "start_detection_test") return { type: "blocked", job: failed };
    return { type: "act", job: "start_detection_test", params: base, reason: "Start the acceptance test of {network}", vars };
  }
  if (!met.has("gates_passed")) {
    const test = state.test;
    const verdicts = test?.verdicts;
    if (verdicts && (verdicts.medium === "failed" || verdicts.high === "failed")) {
      return { type: "act", job: "start_detection_test", params: base, reason: "Start a new acceptance test of {network} after a failed check", vars };
    }
    const length = test ? Math.max(test.plan.medium?.days ?? 0, test.plan.high?.days ?? 0) : 0;
    const elapsed = elapsedDays(test?.start, now);
    if (elapsed < length) return { type: "wait", reason: "test_days", progress: length ? clamp(elapsed / length) : 0, remainingDays: length - elapsed };
    return { type: "act", job: "evaluate_detection_gates", params: base, reason: "Evaluate the acceptance checks of {network} at the end of its test period", vars };
  }

  // 5. Active protection, only through passed checks (the server refuses otherwise).
  if (!met.has("enforcing")) return { type: "act", job: "set_detection_mode", params: { ...base, mode: "enforcing" }, reason: "Turn on active protection for {network}: its acceptance checks passed", vars, danger: true };
  return { type: "done" };
}

/** Whole days for display: at least 1 while any time is left, 0 when none, null if unknown. */
export function daysLeft(remaining: number | null): number | null {
  if (remaining === null) return null;
  return remaining <= 0 ? 0 : Math.max(1, Math.ceil(remaining));
}
