"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useAuth } from "@/components/auth-provider";
import { api, queryString } from "@/lib/api";
import type { ControlJob, ControlOverview, JobKind, Page } from "@/types/operator";

const ACTIVE = new Set(["queued", "running"]);

/** Workers, host reports and job counts; refreshed every 5 s (the worker reports every 15 s). */
export function useControlOverview() {
  return useQuery({
    queryKey: ["control-overview"],
    queryFn: ({ signal }) => api<ControlOverview>("/control/overview", { signal }),
    refetchInterval: 5000,
  });
}

/** A page of jobs; polls quickly while any listed job is queued or running. */
export function useJobs(filters: { kind?: string; status?: string; kinds?: JobKind[] } = {}) {
  const [page, setPage] = useState(1);
  const search = queryString({ kind: filters.kind, status: filters.status, page, size: 25 });
  const result = useQuery({
    queryKey: ["control-jobs", search],
    queryFn: ({ signal }) => api<Page<ControlJob>>(`/control/jobs?${search}`, { signal }),
    refetchInterval: query => (query.state.data?.items.some(job => ACTIVE.has(job.status)) ? 2000 : 10000),
  });
  const items = filters.kinds ? (result.data?.items ?? []).filter(job => filters.kinds?.includes(job.kind)) : result.data?.items ?? [];
  return { ...result, items, page, setPage };
}

/** One job with its output tail, polled every 2 s until it finishes. */
export function useJob(id: string | null) {
  return useQuery({
    queryKey: ["control-job", id],
    queryFn: ({ signal }) => api<ControlJob>(`/control/jobs/${id}`, { signal }),
    enabled: Boolean(id),
    refetchInterval: query => (query.state.data && !ACTIVE.has(query.state.data.status) ? false : 2000),
  });
}

export type JobRequest = { kind: JobKind; params: Record<string, unknown>; reason: string };

/** Record a control request; the control worker executes it. Never retried automatically. */
export function useCreateJob() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (request: JobRequest) => api<ControlJob>("/control/jobs", { method: "POST", body: request }),
    retry: false,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["control-jobs"] });
      await queryClient.invalidateQueries({ queryKey: ["control-overview"] });
    },
  });
}

export function useCancelJob() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) => api<ControlJob>(`/control/jobs/${id}/cancel`, { method: "POST", body: { reason } }),
    retry: false,
    onSuccess: async job => {
      await queryClient.invalidateQueries({ queryKey: ["control-jobs"] });
      await queryClient.invalidateQueries({ queryKey: ["control-job", job.id] });
    },
  });
}

/** Whether the signed-in operator may change the system (admin role). */
export function useCanManage(): boolean {
  const { operator } = useAuth();
  return operator?.permissions.includes("control:manage") ?? false;
}

export const JOB_LABELS: Record<JobKind, string> = {
  train_isolation_forest: "Train Isolation Forest",
  train_autoencoder: "Train Autoencoder",
  learn_novelty_baseline: "Learn novelty baseline",
  check_novelty_drift: "Check baseline drift",
  activate_model: "Activate model",
  retire_model: "Retire model",
  service_action: "Service action",
  start_sensor: "Start sensor",
  stop_sensor: "Stop sensor",
  train_network_detectors: "Train network detectors",
  calibrate_network_fusion: "Calibrate detection",
  activate_detector_bundle: "Activate detector bundle",
  start_detection_test: "Start TEST period",
  evaluate_detection_gates: "Evaluate gates",
  set_detection_mode: "Change detection mode",
  monitor_detection: "Monitor alert budgets",
  train_known_threat: "Train known-threat model",
  retention_run: "Retention pass",
  build_profiles: "Build entity profiles",
  manage_context_entry: "Change detection context",
  set_range_roles: "Set address range roles",
};

/** A sortable, readable version label for new models: 20261029-1415. */
export function suggestedVersion(now = new Date()): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}`;
}
