import { describe, expect, it } from "vitest";
import { availableActions, coverageLevel, daysLeft, nextMove, nextStep, stations } from "./model";
import type { ControlJob, DetectionState, LifecycleStep } from "@/types/operator";

const steps = (met: number): LifecycleStep[] =>
  (["data_collected", "week_covered", "bundle_active", "shadow", "calibrated", "test_started", "gates_passed", "enforcing", "critical_verified"] as const)
    .map((key, index) => ({ key, met: index < met, detail: {} }));

describe("detection lifecycle", () => {
  it("names the first unmet step", () => {
    expect(nextStep(steps(0))?.key).toBe("data_collected");
    expect(nextStep(steps(5))?.key).toBe("test_started");
    expect(nextStep(steps(9))).toBeNull();
  });

  it("grades coverage cells against the busiest one", () => {
    expect(coverageLevel(0, 10)).toBe(0);
    expect(coverageLevel(1, 10)).toBe(1);
    expect(coverageLevel(10, 10)).toBe(4);
  });

  it("offers a TEST only for a calibrated bundle out of learning", () => {
    const base = { steps: steps(4), test: null } as const;
    expect(availableActions({ ...base, mode: "learning", bundle: null })).not.toContain("start_detection_test");
    const calibrated = { id: "b", activated_at: null, critical_verified: false, calibrated: true, members: [] };
    expect(availableActions({ ...base, mode: "shadow", bundle: calibrated })).toContain("start_detection_test");
    expect(availableActions({ ...base, mode: "shadow", bundle: { ...calibrated, calibrated: false } })).not.toContain("start_detection_test");
  });
});

const NOW = new Date("2026-11-14T12:00:00Z");
const options = { now: NOW, version: "20261114-1200", calibrationDays: 2 };
const bundle = { id: "bundle-1", activated_at: "2026-11-10T12:00:00Z", critical_verified: false, calibrated: false, members: [] };

function state(met: number, overrides: Partial<DetectionState> = {}): DetectionState {
  const list = steps(met);
  list[0].detail = { days: met > 0 ? 11 : 6, needed: 11 };
  list[1].detail = { covered: met > 1 ? 168 : 120, needed: 168 };
  return { network_id: "net-1", network: "office-lan", mode: met >= 4 ? "shadow" : "learning", bundle: met >= 3 ? bundle : null, test: null, data: { complete: 0, incomplete: 0, first: null, last: null, days: 0, coverage: [], covered_slots: 0 }, journal: [], steps: list, ...overrides };
}

function job(kind: ControlJob["kind"], status: ControlJob["status"], result: Record<string, unknown> | null = null): ControlJob {
  return { id: `${kind}-${status}`, kind, params: { network_id: "net-1" }, status, requested_by: "admin", reason: "r", worker_id: null, result, error: status === "failed" ? "BASELINE_NOT_REPRESENTATIVE" : null, cancel_requested_at: null, created_at: NOW.toISOString(), started_at: null, finished_at: null };
}

describe("protection journey", () => {
  it("folds the conditions into five stations with one current", () => {
    expect(stations(steps(0)).map(item => item.status)).toEqual(["current", "upcoming", "upcoming", "upcoming", "upcoming"]);
    expect(stations(steps(4)).map(item => item.status)).toEqual(["done", "done", "current", "upcoming", "upcoming"]);
    expect(stations(steps(9)).every(item => item.status === "done")).toBe(true);
  });

  it("waits while learning, with the share collected and the days left", () => {
    const move = nextMove(state(0), [], options);
    expect(move).toMatchObject({ type: "wait", reason: "collecting", remainingDays: 5 });
    expect(move.type === "wait" && move.progress).toBeCloseTo(6 / 11);
    expect(nextMove(state(1), [], options)).toMatchObject({ type: "wait", reason: "covering", remainingDays: null });
  });

  it("trains, then activates the produced bundle, then starts silent monitoring", () => {
    expect(nextMove(state(2), [], options)).toMatchObject({ type: "act", job: "train_network_detectors", params: { network_id: "net-1", model_version: "20261114-1200" } });
    expect(nextMove(state(2), [job("train_network_detectors", "succeeded", { bundle_id: "bundle-9" })], options)).toMatchObject({ type: "act", job: "activate_detector_bundle", params: { bundle_id: "bundle-9" } });
    expect(nextMove(state(3, { mode: "learning" }), [], options)).toMatchObject({ type: "act", job: "set_detection_mode", params: { mode: "shadow" } });
  });

  it("follows a running job and surfaces a failed one", () => {
    expect(nextMove(state(2), [job("train_network_detectors", "running")], options)).toMatchObject({ type: "wait", reason: "job_running" });
    expect(nextMove(state(2), [job("train_network_detectors", "failed")], options)).toMatchObject({ type: "blocked" });
  });

  it("calibrates only after the silent-monitoring days", () => {
    const early = state(4, { journal: [{ action: "mode_changed", from_mode: "learning", to_mode: "shadow", bundle_id: "bundle-1", actor: "a", reason: "r", details: {}, at: "2026-11-13T12:00:00Z" }] });
    expect(nextMove(early, [], options)).toMatchObject({ type: "wait", reason: "silent_days", remainingDays: 1 });
    expect(nextMove(state(4), [], options)).toMatchObject({ type: "act", job: "calibrate_network_fusion", params: { since: "2026-11-10T12:00:00Z" } });
  });

  it("waits out the test period, evaluates, and offers active protection last", () => {
    const test = { attempt: 1, start: "2026-11-12T12:00:00Z", plan: { medium: { level: "medium", days: 3, max_incidents: 2 }, high: { level: "high", days: 5, max_incidents: 1 }, critical: { level: "critical", days: 21, max_incidents: 0 } }, evaluated_at: null, verdicts: null, gates: null };
    expect(nextMove(state(6, { test }), [], options)).toMatchObject({ type: "wait", reason: "test_days", remainingDays: 3 });
    expect(nextMove(state(6, { test: { ...test, start: "2026-11-01T12:00:00Z" } }), [], options)).toMatchObject({ type: "act", job: "evaluate_detection_gates" });
    expect(nextMove(state(6, { test: { ...test, verdicts: { medium: "failed", high: "pending", critical: "pending" } } }), [], options)).toMatchObject({ type: "act", job: "start_detection_test" });
    expect(nextMove(state(7), [], options)).toMatchObject({ type: "act", job: "set_detection_mode", params: { mode: "enforcing" }, danger: true });
    expect(nextMove(state(9, { mode: "enforcing" }), [], options)).toEqual({ type: "done" });
  });

  it("rounds the time left up to whole days", () => {
    expect(daysLeft(null)).toBeNull();
    expect(daysLeft(0)).toBe(0);
    expect(daysLeft(0.2)).toBe(1);
    expect(daysLeft(4.5)).toBe(5);
  });
});
