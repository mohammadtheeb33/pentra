"use client";

import { useQuery } from "@tanstack/react-query";
import { Network, ShieldCheck, TriangleAlert } from "lucide-react";
import { usePathname, useRouter } from "next/navigation";
import { useDetectionState } from "@/features/detection/hooks";
import { useCurrentNetwork } from "@/features/networks/network-context";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { ControlOverview, DetectionMode } from "@/types/operator";

/** The operator's words for each detection mode (the stored mode stays in the tooltip). */
export const MODE_LABELS: Record<DetectionMode, string> = {
  learning: "Learning",
  shadow: "Silent monitoring",
  enforcing: "Active protection",
};

/** Whether automated responses only simulate, from the worker's allowlisted switches. */
function useDryRun(): boolean | null {
  const overview = useQuery({
    queryKey: ["control-overview"],
    queryFn: ({ signal }) => api<ControlOverview>("/control/overview", { signal }),
    refetchInterval: 60000,
    staleTime: 30000,
  });
  const worker = overview.data?.workers.find(item => item.online) ?? overview.data?.workers[0];
  const value = worker?.report.configuration?.DRY_RUN;
  if (!worker) return null;
  return (value ?? "true").toLowerCase() !== "false";
}

/** Top-bar context: which network the console is on, its protection mode, simulation mode. */
export function NetworkBar() {
  const { t } = useI18n();
  const router = useRouter();
  const pathname = usePathname();
  const { network, networks, select } = useCurrentNetwork();
  const detection = useDetectionState(network?.id ?? null);
  const dryRun = useDryRun();
  const mode = detection.data?.mode;

  const change = (id: string) => {
    select(id);
    if (/^\/networks\/[^/]+$/.test(pathname)) router.push(`/networks/${id}`);
  };

  return <div className="network-bar">
    {network && <div className="network-pick">
      <Network size={15} aria-hidden />
      {networks.length > 1
        ? <select aria-label={t("Network")} value={network.id} onChange={event => change(event.target.value)}>{networks.map(item => <option key={item.id} value={item.id}>{item.name}</option>)}</select>
        : <strong className="mono">{network.name}</strong>}
      {mode && <span className={`badge mode-${mode}`} title={t(mode)}>{t(MODE_LABELS[mode])}</span>}
    </div>}
    {dryRun !== null && (dryRun
      ? <span className="safety-chip calm" title={t("DRY_RUN=true: automated responses are simulated, nothing on the network is changed.")}><ShieldCheck size={14} aria-hidden /> {t("Simulation mode")}</span>
      : <span className="safety-chip warn" title={t("DRY_RUN=false: approved responses may change the lab network.")}><TriangleAlert size={14} aria-hidden /> {t("Live responses")}</span>)}
  </div>;
}
