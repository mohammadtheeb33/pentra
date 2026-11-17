"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, Download, Play, RotateCcw, Square } from "lucide-react";
import Link from "next/link";
import { useState, type ReactNode } from "react";
import { TimestampDisplay } from "@/components/ui";
import { useCanManage, useCreateJob } from "@/features/control/hooks";
import { ReasonDialog } from "@/features/control/jobs";
import { SOURCES } from "@/features/control/network-wizard";
import { api } from "@/lib/api";
import { ago, count } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { ControlWorker, NetworkDetail, NetworkProfile, SensorState } from "@/types/operator";

export type NetworkAction = "start" | "stop" | "archive" | "activate";

/** The worker's report of this network's managed sensor, if it runs one. */
export function sensorOf(worker: ControlWorker | undefined, id: string): SensorState | undefined {
  return worker?.report.sensors?.find(sensor => sensor.network_id === id);
}

/** Download the network's agent configuration (no token inside) for a sensor on another host. */
export async function downloadConfig(network: NetworkProfile): Promise<void> {
  const text = await api<string>(`/networks/${network.id}/agent-env`, { text: true });
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `adis-sensor-${network.name}.env`;
  link.click();
  URL.revokeObjectURL(url);
}

/** The network's detail (agent, event counts), shared by its card and its page. */
export function useNetworkDetail(id: string | null, refetchInterval = 15000) {
  return useQuery({
    queryKey: ["network", id],
    queryFn: ({ signal }) => api<NetworkDetail>(`/networks/${id}`, { signal }),
    enabled: Boolean(id),
    refetchInterval,
  });
}

/**
 * Sensor start/stop (audited control jobs) and archive/reactivate, each behind the reason
 * dialog. Returns the request function and the dialog to render once on the page.
 */
export function useNetworkActions(): { request: (network: NetworkProfile, action: NetworkAction) => void; dialog: ReactNode } {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const createJob = useCreateJob();
  const [pending, setPending] = useState<{ network: NetworkProfile; action: NetworkAction } | null>(null);
  const changeStatus = useMutation({
    mutationFn: ({ network, action, reason }: { network: NetworkProfile; action: "archive" | "activate"; reason: string }) => api<NetworkProfile>(`/networks/${network.id}/${action}`, { method: "POST", body: { reason } }),
    retry: false,
    onSuccess: async () => {
      await Promise.all(["networks", "network", "workspaces"].map(key => queryClient.invalidateQueries({ queryKey: [key] })));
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
  const titles: Record<NetworkAction, string> = { start: t("Start sensor"), stop: t("Stop sensor"), archive: t("Archive network"), activate: t("Reactivate network") };
  const dialog = <ReasonDialog
    open={pending !== null}
    title={pending ? titles[pending.action] : ""}
    danger={pending?.action === "stop" || pending?.action === "archive"}
    confirmLabel={pending ? titles[pending.action] : ""}
    pending={createJob.isPending || changeStatus.isPending}
    error={(createJob.error ?? changeStatus.error)?.message ?? null}
    onClose={() => { setPending(null); createJob.reset(); changeStatus.reset(); }}
    onConfirm={confirm}
    description={pending && <p>{t("Network")}: <strong>{pending.network.name}</strong> · {t(SOURCES.find(item => item.kind === pending.network.source_kind)?.title ?? "")}</p>}
  />;
  return { request: (network, action) => setPending({ network, action }), dialog };
}

/** One network: its sensor, agent contact and event counts, with its controls. */
export function NetworkCard({ network, worker, onAction, linked = true }: { network: NetworkProfile; worker: ControlWorker | undefined; onAction: (action: NetworkAction) => void; linked?: boolean }) {
  const { t } = useI18n();
  const canManage = useCanManage();
  const [open, setOpen] = useState(!linked);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const detail = useNetworkDetail(network.id);
  const sensor = sensorOf(worker, network.id);
  const source = SOURCES.find(item => item.kind === network.source_kind);
  const Icon = source?.icon;
  const remote = network.deployment === "remote_host";
  const sensorState = remote ? t("Runs on another host") : sensor?.running ? t("Running · pid {pid}", { pid: sensor.pid }) : sensor?.stopped ? t("Stopped") : sensor ? t("Exited (status {code})", { code: sensor.exit_code ?? "?" }) : t("Not running");
  const tone = sensor?.running ? "running" : sensor && !sensor.running && !sensor.stopped ? "exited" : "idle";
  return <article className={`network-card ${network.status === "archived" ? "archived" : ""}`}>
    <header>
      <span className="source-icon">{Icon && <Icon size={19} />}</span>
      <div className="grow"><h3>{linked ? <Link href={`/networks/${network.id}`} className="network-link">{network.name}</Link> : network.name}</h3><p>{network.description || t(source?.title ?? network.source_kind)}</p></div>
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
      {linked && <Link href={`/networks/${network.id}`} className="button secondary">{t("Open network")}</Link>}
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
