"use client";

import { useQuery } from "@tanstack/react-query";
import { Plus } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { EmptyState, ErrorState, LoadingSkeleton, Panel } from "@/components/ui";
import { useCanManage, useControlOverview } from "@/features/control/hooks";
import { JobsPanel } from "@/features/control/jobs";
import { ConnectThisDevice } from "@/features/control/connect-device";
import { NetworkWizard } from "@/features/control/network-wizard";
import { NetworkCard, useNetworkActions } from "@/features/networks/network-card";
import { useWorkspace } from "@/features/workspaces/workspace-provider";
import { WorkerStrip } from "@/features/control/worker-strip";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { NetworkProfile, Page } from "@/types/operator";

export default function NetworksPage() {
  const { t } = useI18n();
  const { workspace } = useWorkspace();
  const canManage = useCanManage() && workspace?.role === "admin";
  const overview = useControlOverview();
  const worker = overview.data?.workers.find(item => item.online) ?? overview.data?.workers[0];
  const [status, setStatus] = useState<"active" | "archived" | "">("active");
  const [wizard, setWizard] = useState(false);
  const [created, setCreated] = useState<NetworkProfile | null>(null);
  const networks = useQuery({ queryKey: ["networks", status], queryFn: ({ signal }) => api<Page<NetworkProfile>>(`/networks?size=100${status ? `&status=${status}` : ""}`, { signal }) });
  const actions = useNetworkActions();

  return <div className="section-stack">
    {workspace?.kind !== "lab" && <ConnectThisDevice compact />}
    <WorkerStrip worker={worker} loading={overview.isPending} />
    <div className="toolbar">
      <div className="segmented" role="radiogroup" aria-label={t("Network status filter")}>
        {([["active", t("Active")], ["archived", t("Archived")], ["", t("All")]] as const).map(([value, label]) => <button key={value || "all"} type="button" role="radio" aria-checked={status === value} className={status === value ? "active" : ""} onClick={() => setStatus(value)}>{label}</button>)}
      </div>
      {canManage ? <div className="toolbar-group"><Link className="button primary" href="/setup"><Plus size={16} /> {t("Set up a network")}</Link><button className="button secondary" onClick={() => { setWizard(true); setCreated(null); }}>{t("Advanced: other sources")}</button></div> :<span className="subtle-note">{t("Only an admin of this workspace can connect networks and control sensors.")}</span>}
    </div>
    {wizard && <NetworkWizard worker={worker} onCancel={() => setWizard(false)} onDone={profile => { setWizard(false); setCreated(profile); }} />}
    {created && <div className="notice info empty-hint"><span>{t("Network {name} is registered.", { name: created.name })} {created.deployment === "this_host" ? t("Its sensor start was requested; its state appears on the card within seconds.") : t("Download its agent config and run the agent on its host.")}</span><button className="button secondary" onClick={() => setCreated(null)}>{t("Dismiss")}</button></div>}
    {networks.isPending ? <LoadingSkeleton rows={4} /> : networks.isError ? <ErrorState message={networks.error.message} retry={() => networks.refetch()} /> : networks.data.items.length
      ? <div className="network-grid">{networks.data.items.map(network => <NetworkCard key={network.id} network={network} worker={worker} onAction={action => actions.request(network, action)} />)}</div>
      : <Panel><EmptyState title={t("No networks connected yet")} description={t("Connect a network to start collecting its telemetry: packet capture, NetFlow, syslog, Windows logs or files.")} /></Panel>}
    <JobsPanel title={t("Sensor jobs")} kinds={["start_sensor", "stop_sensor"]} />
    {actions.dialog}
  </div>;
}
