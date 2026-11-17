"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, queryString } from "@/lib/api";
import type { DetectionIncident, DetectionState, IncidentDetail, Page, VerdictOutcome } from "@/types/operator";

/** A network's lifecycle state; refreshed every 15 s (jobs change it). */
export function useDetectionState(networkId: string | null) {
  return useQuery({
    queryKey: ["detection", networkId],
    queryFn: ({ signal }) => api<DetectionState>(`/networks/${networkId}/detection`, { signal }),
    enabled: Boolean(networkId),
    refetchInterval: 15000,
  });
}

export function useIncidents(networkId: string | null, status: "open" | "closed" | "", page: number) {
  const search = queryString({ status, page, size: 20 });
  return useQuery({
    queryKey: ["incidents", networkId, search],
    queryFn: ({ signal }) => api<Page<DetectionIncident>>(`/networks/${networkId}/incidents?${search}`, { signal }),
    enabled: Boolean(networkId),
    refetchInterval: 15000,
  });
}

export function useIncident(id: string | null) {
  return useQuery({
    queryKey: ["incident", id],
    queryFn: ({ signal }) => api<IncidentDetail>(`/incidents/${id}`, { signal }),
    enabled: Boolean(id),
  });
}

/** An analyst's verdict: labels the incident's events (confirmed grade). Never retried. */
export function useVerdict() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, verdict, reason }: { id: string; verdict: "malicious" | "benign"; reason: string }) =>
      api<VerdictOutcome>(`/incidents/${id}/verdict`, { method: "POST", body: { verdict, reason } }),
    retry: false,
    onSuccess: async outcome => {
      await queryClient.invalidateQueries({ queryKey: ["incident", outcome.incident_id] });
    },
  });
}
