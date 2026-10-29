"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, Download, Play, Plus, RotateCcw, Square } from "lucide-react";
import { useState } from "react";
import { EmptyState, ErrorState, LoadingSkeleton, Panel, TimestampDisplay } from "@/components/ui";
import { useCanManage, useControlOverview, useCreateJob } from "@/features/control/hooks";
import { JobsPanel, ReasonDialog } from "@/features/control/jobs";
import { ConnectThisDevice } from "@/features/control/connect-device";
import { NetworkWizard, SOURCES } from "@/features/control/network-wizard";
import { useWorkspace } from "@/features/workspaces/workspace-provider";
import { WorkerStrip } from "@/features/control/worker-strip";
import { api } from "@/lib/api";
import { ago, count } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { ControlWorker, NetworkDetail, NetworkProfile, Page, SensorState } from "@/types/operator";

type Pending = { network: NetworkProfile; action: "start" | "stop" | "archive" | "activate" } | null;

function sensorOf(worker: ControlWorker | undefined, id: string): SensorState | undefined {
  return worker?.report.sensors?.find(sensor => sensor.network_id === id);
}

async function downloadConfig(network: NetworkProfile): Promise<void> {
  const text = await api<string>(`/networks/${network.id}/agent-env`, { text: true });
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `adis-sensor-${network.name}.env`;
  link.click();
  URL.revokeObjectURL(url);
}

function NetworkCard({ network, worker, onAction }: { network: NetworkProfile; worker: ControlWorker | undefined; onAction: (action: "start" | "stop" | "archive" | "activate") => void }) {
  const { t } = useI18n();
  const canManage = useCanManage();
  const [open, setOpen] = useState(false);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const detail = useQuery({ queryKey: ["network", network.id], queryFn: ({ signal }) => api<NetworkDetail>(`/networks/${network.id}`, { signal }), refetchInterval: 15000 });
  const sensor = sensorOf(worker, network.id);
  const source = SOURCES.find(item => item.kind === network.source_kind);
  const Icon = source?.icon;
  const remote = network.deployment === "remote_host";
  const sensorState = remote ? t("Runs on another host") : sensor?.running ? t("Running · pid {pid}", { pid: sensor.pid }) : sensor?.stopped ? t("Stopped") : sensor ? t("Exited (status {code})", { code: sensor.exit_code ?? "?" }) : t("Not running");
  const tone = sensor?.running ? "running" : sensor && !sensor.running && !sensor.stopped ? "exited" : "idle";
  return <article className={`network-card ${network.status === "archived" ? "archived" : ""}`}>
    <header>
      <span className="source-icon">{Icon && <Icon size={19} />}</span>
      <div className="grow"><h3>{network.name}</h3><p>{network.description || t(source?.title ?? network.source_kind)}</p></div>
      <span className={`badge ${network.status === "active" ? "status-active" : "status-cancelled"}`}>{t(network.status)}</span>
    </header>
    <div className="chips">{network.cidrs.length ? network.cidrs.map(cidr => <span key={cidr} className="chip mono">{cidr}</span>) : <span className="chip">{t("No networks listed")}</span>}</div>
    <div className="network-stats">
      <div><small>{t("Sensor")}</small><strong className={`sensor-${tone}`}><i className="sensor-dot" /> {sensorState}</strong></div>
      <div><small>{t("Agent last seen")}</small><strong>{detail.data?.agent?.last_seen ? ago(detail.data.agent.last_seen, undefined, t) : t("never")}</strong></div>
      <div><small>{t("Events, last hour")}</small><strong>{count(detail.data?.events.last_hour ?? 0)}</strong></div>
      <div><small>{t("Events, last day")}</small><strong>{count(detail.data?.events.last_day ?? 0)}</strong></div>
    </div>
    <div className="card-actions">
      {canManage && network.status === "active" && !remote && (sensor?.running
        ? <button className="button secondary" onClick={() => onAction("stop")}><Square size={14} /> {t("Stop sensor")}</button>
        : <button className="button primary" onClick={() => onAction("start")}><Play size={14} /> {t("Start sensor")}</button>)}
      <button className="button secondary" onClick={() => { setDownloadError(null); downloadConfig(network).catch(error => setDownloadError(error instanceof Error ? error.message : t("Download failed."))); }}><Download size={14} /> {t("Agent config (.env)")}</button>
      {canManage && (network.status === "active"
        ? <button className="button secondary" onClick={() => onAction("archive")}><Archive size={14} /> {t("Archive")}</button>
        : <button className="button secondary" onClick={() => onAction("activate")}><RotateCcw size={14} /> {t("Reactivate")}</button>)}
      <button className="link-button" onClick={() => setOpen(!open)}>{open ? t("Hide details") : t("Details")}</button>
    </div>
    {downloadError && <p className="notice error">{downloadError}</p>}
    {open && <div className="network-more">
      <div className="kv-list">
        <div><span>{t("Telemetry source")}</span><strong>{t(source?.title ?? network.source_kind)}</strong></div>
        <div><span>{t("Authorized by")}</span><span className="mono">{network.authorized_by}</span></div>
        <div><span>{t("Authorization")}</span><span>{network.authorization_note}</span></div>
        <div><span>{t("Registered")}</span><TimestampDisplay value={network.created_at} /></div>
        <div><span>{t("Collector settings")}</span><pre className="code-block small">{JSON.stringify(network.settings, null, 2)}</pre></div>
      </div>
      {remote && <div className="notice info"><strong>{t("Run this sensor on its host")}</strong><ol className="steps-list"><li>{t("Copy an ADIS checkout (or the agent package) to the host and install its Python requirements.")}</li><li>{t("Download the agent config above and save it as .env next to the checkout.")}</li><li>{t("Give the agent its own ingest token: add it to API_INGEST_TOKENS on the ADIS API and set AGENT_TOKEN in the file.")}</li><li>{t("Run: python -m apps.agent run — the agent registers and appears here.")}</li></ol></div>}
      {sensor?.log_tail && <><p className="eyebrow">{t("SENSOR OUTPUT")}</p><pre className="code-block log">{sensor.log_tail}</pre></>}
    </div>}
  </article>;
}

export default function NetworksPage() {
  const { t } = useI18n();
  const { workspace } = useWorkspace();
  const canManage = useCanManage() && workspace?.role === "admin";
  const queryClient = useQueryClient();
  const overview = useControlOverview();
  const worker = overview.data?.workers.find(item => item.online) ?? overview.data?.workers[0];
  const [status, setStatus] = useState<"active" | "archived" | "">("active");
  const [wizard, setWizard] = useState(false);
  const [created, setCreated] = useState<NetworkProfile | null>(null);
  const [pending, setPending] = useState<Pending>(null);
  const networks = useQuery({ queryKey: ["networks", status], queryFn: ({ signal }) => api<Page<NetworkProfile>>(`/networks?size=100${status ? `&status=${status}` : ""}`, { signal }) });
  const createJob = useCreateJob();
  const changeStatus = useMutation({
    mutationFn: ({ network, action, reason }: { network: NetworkProfile; action: "archive" | "activate"; reason: string }) => api<NetworkProfile>(`/networks/${network.id}/${action}`, { method: "POST", body: { reason } }),
    retry: false,
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ["networks"] });
      await queryClient.invalidateQueries({ queryKey: ["workspaces"] });
    },
  });

  const confirm = (reason: string) => {
    if (!pending) return;
    const done = () => setPending(null);
    if (pending.action === "start" || pending.action === "stop") {
      createJob.mutate({ kind: pending.action === "start" ? "start_sensor" : "stop_sensor", params: { network_id: pending.network.id }, reason }, { onSuccess: done });
    } else {
      changeStatus.mutate({ network: pending.network, action: pending.action, reason }, { onSuccess: done });
    }
  };
  const titles = { start: t("Start sensor"), stop: t("Stop sensor"), archive: t("Archive network"), activate: t("Reactivate network") };

  return <div className="section-stack">
    {workspace?.kind !== "lab" && <ConnectThisDevice compact />}
    <WorkerStrip worker={worker} loading={overview.isPending} />
    <div className="toolbar">
      <div className="segmented" role="radiogroup" aria-label={t("Network status filter")}>
        {([["active", t("Active")], ["archived", t("Archived")], ["", t("All")]] as const).map(([value, label]) => <button key={value || "all"} type="button" role="radio" aria-checked={status === value} className={status === value ? "active" : ""} onClick={() => setStatus(value)}>{label}</button>)}
      </div>
      {canManage ? <button className="button primary" onClick={() => { setWizard(true); setCreated(null); }}><Plus size={16} /> {t("Advanced: other sources")}</button> : <span className="subtle-note">{t("Only an admin of this workspace can connect networks and control sensors.")}</span>}
    </div>
    {wizard && <NetworkWizard worker={worker} onCancel={() => setWizard(false)} onDone={profile => { setWizard(false); setCreated(profile); }} />}
    {created && <div className="notice info empty-hint"><span>{t("Network {name} is registered.", { name: created.name })} {created.deployment === "this_host" ? t("Its sensor start was requested; its state appears on the card within seconds.") : t("Download its agent config and run the agent on its host.")}</span><button className="button secondary" onClick={() => setCreated(null)}>{t("Dismiss")}</button></div>}
    {networks.isPending ? <LoadingSkeleton rows={4} /> : networks.isError ? <ErrorState message={networks.error.message} retry={() => networks.refetch()} /> : networks.data.items.length
      ? <div className="network-grid">{networks.data.items.map(network => <NetworkCard key={network.id} network={network} worker={worker} onAction={action => setPending({ network, action })} />)}</div>
      : <Panel><EmptyState title={t("No networks connected yet")} description={t("Connect a network to start collecting its telemetry: packet capture, NetFlow, syslog, Windows logs or files.")} /></Panel>}
    <JobsPanel title={t("Sensor jobs")} kinds={["start_sensor", "stop_sensor"]} />
    <ReasonDialog open={pending !== null} title={pending ? titles[pending.action] : ""} danger={pending?.action === "stop" || pending?.action === "archive"} confirmLabel={pending ? titles[pending.action] : ""} pending={createJob.isPending || changeStatus.isPending} error={(createJob.error ?? changeStatus.error)?.message ?? null} onClose={() => { setPending(null); createJob.reset(); changeStatus.reset(); }} onConfirm={confirm} description={pending && <p>{t("Network")}: <strong>{pending.network.name}</strong> · {t(SOURCES.find(item => item.kind === pending.network.source_kind)?.title ?? "")}</p>} />
  </div>;
}
