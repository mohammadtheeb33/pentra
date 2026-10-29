"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, Circle, Home, Loader2, RefreshCw, Router, ShieldCheck, Wifi, XCircle } from "lucide-react";
import { useState } from "react";
import { useCanManage, useControlOverview, useCreateJob, useJob } from "@/features/control/hooks";
import { useWorkspace } from "@/features/workspaces/workspace-provider";
import { api } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import type { NetworkDetail, ThisDeviceResult } from "@/types/operator";

const NAME = /^[a-z0-9][a-z0-9-]{1,62}$/;
const NPCAP_DOWNLOAD = "https://npcap.com/#download";

/** A network name from free text: lower case, digits and dashes only. */
export function slugName(value: string): string {
  return value.toLowerCase().normalize("NFKD").replace(/[^a-z0-9-]+/g, "-").replace(/-{2,}/g, "-").replace(/^-+/, "").slice(0, 63);
}

type Step = { label: string; state: "done" | "active" | "waiting" | "failed"; detail?: string };

function Steps({ steps }: { steps: Step[] }) {
  return <ol className="connect-steps">{steps.map(step => {
    const Icon = step.state === "done" ? CheckCircle2 : step.state === "failed" ? XCircle : step.state === "active" ? Loader2 : Circle;
    return <li key={step.label} className={`connect-step ${step.state}`}><Icon size={18} className={step.state === "active" ? "spin" : undefined} /><div><strong>{step.label}</strong>{step.detail && <small>{step.detail}</small>}</div></li>;
  })}</ol>;
}

/**
 * One click to monitor the network this computer is on: the control worker reports the
 * network (default route), the server registers it in the current workspace and starts
 * its sensor. Then the card follows the sensor until the first events arrive.
 */
export function ConnectThisDevice({ compact = false, onConnected, onFinished }: { compact?: boolean; onConnected?: () => void; onFinished?: () => void }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const canControl = useCanManage();
  const { workspace } = useWorkspace();
  const overview = useControlOverview();
  const [name, setName] = useState("home");
  const [consent, setConsent] = useState(false);
  const [result, setResult] = useState<ThisDeviceResult | null>(null);
  const job = useJob(result?.job.id ?? null);
  const retry = useCreateJob();
  const [retryJob, setRetryJob] = useState<string | null>(null);
  const retried = useJob(retryJob);
  const network = useQuery({
    queryKey: ["network", result?.network.id],
    queryFn: ({ signal }) => api<NetworkDetail>(`/networks/${result?.network.id}`, { signal }),
    enabled: Boolean(result),
    refetchInterval: 5000,
  });
  const connect = useMutation({
    mutationFn: () => api<ThisDeviceResult>("/networks/this-device", { method: "POST", body: { name, authorized: true } }),
    retry: false,
    onSuccess: async data => {
      setResult(data);
      onConnected?.();
      await Promise.all(["networks", "workspaces", "control-overview", "control-jobs"].map(key => queryClient.invalidateQueries({ queryKey: [key] })));
    },
  });

  const worker = overview.data?.workers.find(item => item.online);
  const detected = worker?.report.interfaces?.local_network ?? null;
  const capture = worker?.report.interfaces?.capture_available ?? false;
  const allowed = canControl && (workspace?.role === "admin");

  if (result) {
    const sensorJob = retried.data ?? job.data;
    const started = sensorJob?.status === "succeeded";
    const failed = sensorJob?.status === "failed" || sensorJob?.status === "cancelled";
    const receiving = Boolean(network.data?.latest_event_at) || (network.data?.events.last_hour ?? 0) > 0;
    const steps: Step[] = [
      { label: t("Network registered"), state: "done", detail: `${result.network.cidrs.join(", ")} · ${result.network.name}` },
      { label: t("Starting the sensor on this computer"), state: started ? "done" : failed ? "failed" : "active", detail: failed ? sensorJob?.error ?? undefined : undefined },
      { label: t("Waiting for the first events"), state: receiving ? "done" : started ? "active" : "waiting", detail: receiving ? t("Telemetry is arriving from your network.") : started ? t("Usually under a minute.") : undefined },
    ];
    return <section className={`connect-card ${compact ? "compact" : ""}`}>
      <header><span className="connect-icon"><Home size={22} /></span><div><h2>{receiving ? t("Your network is connected") : t("Connecting your network…")}</h2><p>{t("Everything this sensor sends is visible only in this workspace.")}</p></div></header>
      <Steps steps={steps} />
      {onFinished && (receiving || started) && <div className="card-actions"><button className="button primary" onClick={onFinished}>{t("Open my dashboard")}</button></div>}
      {failed && <div className="card-actions">
        <button className="button primary" disabled={retry.isPending} onClick={() => retry.mutate({ kind: "start_sensor", params: { network_id: result.network.id }, reason: t("Retry starting the sensor of my network") }, { onSuccess: created => setRetryJob(created.id) })}><RefreshCw size={14} /> {t("Try again")}</button>
        {retry.error && <span className="notice error">{retry.error.message}</span>}
      </div>}
    </section>;
  }

  let body: React.ReactNode;
  if (overview.isPending) body = <p className="subtle-note"><Loader2 size={14} className="spin" /> {t("Looking at this computer's network…")}</p>;
  else if (!allowed) body = <div className="notice info">{workspace?.kind === "lab" ? t("The lab workspace holds replayed data; switch to your workspace to connect a network.") : t("Only an administrator of this ADIS installation can connect this computer's network.")}</div>;
  else if (!worker) body = <div className="notice warn"><strong>{t("The ADIS control worker is not running on this computer.")}</strong><p>{t("Start it, then come back to this page:")}</p><pre className="code-block small">python -m apps.control_worker</pre></div>;
  else if (!detected) body = <div className="notice warn">{t("This computer is not connected to a private (home or office) network right now. Connect to your Wi-Fi or cable, then wait a few seconds.")}</div>;
  else {
    const valid = NAME.test(name);
    body = <>
      <div className="detected-network">
        <div><Wifi size={18} /><span><small>{t("Your network")}</small><strong className="mono">{detected.cidr}</strong></span></div>
        <div><Router size={18} /><span><small>{t("Router")}</small><strong className="mono">{detected.gateway}</strong></span></div>
        <div><ShieldCheck size={18} /><span><small>{t("This computer")}</small><strong className="mono">{detected.address}</strong><em>{detected.interface}</em></span></div>
      </div>
      <div className={`notice ${capture ? "info" : "warn"}`}>
        {capture
          ? t("ADIS will record the network flows of this computer on {iface} (headers only, no content).", { iface: detected.interface })
          : <>{t("Packet capture is not installed, so ADIS will start with this computer's Windows logs.")} {t("To also watch network traffic, install Npcap (free, choose “WinPcap API-compatible mode”), then press Check again.")} <a href={NPCAP_DOWNLOAD} target="_blank" rel="noreferrer">npcap.com</a> · <button type="button" className="link-button" onClick={() => void overview.refetch()}>{t("Check again")}</button></>}
      </div>
      <label className="form-field"><span>{t("Network name")}</span><input value={name} onChange={event => setName(slugName(event.target.value))} aria-invalid={!valid} maxLength={63} /><small>{valid ? t("Lower-case letters, digits and dashes, e.g. home or office.") : t("Use 2–63 lower-case letters, digits or dashes.")}</small></label>
      <label className="consent"><input type="checkbox" checked={consent} onChange={event => setConsent(event.target.checked)} /><span>{t("This is my own network, or I am authorized to monitor it.")}</span></label>
      <div className="card-actions">
        <button className="button primary large" disabled={!consent || !valid || connect.isPending} onClick={() => connect.mutate()}>{connect.isPending ? <Loader2 size={16} className="spin" /> : <Home size={16} />} {t("Connect my network")}</button>
      </div>
      {connect.error && <p className="notice error">{connect.error.message}</p>}
    </>;
  }
  return <section className={`connect-card ${compact ? "compact" : ""}`}>
    <header><span className="connect-icon"><Home size={22} /></span><div><h2>{t("Connect the network this computer is on")}</h2><p>{t("ADIS finds your network automatically. Confirm it is yours and press Connect: the sensor starts on this computer and its data stays in this workspace.")}</p></div></header>
    {body}
  </section>;
}
