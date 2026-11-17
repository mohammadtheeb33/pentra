"use client";

import { CheckCircle2, Circle, Download, Loader2, RefreshCw, XCircle } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { useCreateJob, useJob } from "@/features/control/hooks";
import { downloadConfig, useNetworkDetail } from "@/features/networks/network-card";
import { CopyCommand } from "@/features/setup/readiness";
import { count } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { NetworkProfile } from "@/types/operator";

type Checkpoint = { label: string; state: "done" | "active" | "waiting" | "failed"; detail?: string };

function Checkpoints({ items }: { items: Checkpoint[] }) {
  return <ol className="connect-steps">{items.map(item => {
    const Icon = item.state === "done" ? CheckCircle2 : item.state === "failed" ? XCircle : item.state === "active" ? Loader2 : Circle;
    return <li key={item.label} className={`connect-step ${item.state}`}><Icon size={18} className={item.state === "active" ? "spin" : undefined} aria-hidden /><div><strong>{item.label}</strong>{item.detail && <small>{item.detail}</small>}</div></li>;
  })}</ol>;
}

/**
 * Follows a newly registered network until its first events arrive: the sensor's start job
 * on the ADIS host, or the agent calling in from another host.
 */
export function VerifyConnection({ network, sensorJobId }: { network: NetworkProfile; sensorJobId: string | null }) {
  const { t } = useI18n();
  const remote = network.deployment === "remote_host";
  const [retryId, setRetryId] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const job = useJob(retryId ?? sensorJobId);
  const retry = useCreateJob();
  const detail = useNetworkDetail(network.id, 5000);
  const lastHour = detail.data?.events.last_hour ?? 0;
  const receiving = Boolean(detail.data?.latest_event_at) || lastHour > 0;
  const called = Boolean(detail.data?.agent?.last_seen);
  const started = remote ? called : job.data?.status === "succeeded";
  const failed = !remote && (job.data?.status === "failed" || job.data?.status === "cancelled" || (!sensorJobId && !retryId));

  const items: Checkpoint[] = [
    { label: t("Network registered"), state: "done", detail: `${network.name} · ${network.cidrs.join(", ") || t("None listed")}` },
    remote
      ? { label: t("Sensor calls in from its computer"), state: called ? "done" : "active", detail: called ? undefined : t("Waiting for the sensor to call in…") }
      : { label: t("Sensor started on the ADIS computer"), state: started ? "done" : failed ? "failed" : "active", detail: failed ? job.data?.error ?? t("The sensor start was not requested.") : undefined },
    { label: t("First data received"), state: receiving ? "done" : started ? "active" : "waiting", detail: receiving ? t("{count} events in the last hour.", { count: count(lastHour) }) : started ? t("Usually under a minute.") : undefined },
  ];

  return <div className="section-stack">
    <Checkpoints items={items} />
    {remote && !called && <div className="install-card">
      <h3>{t("Install the sensor on its computer")}</h3>
      <ol className="install-steps">
        <li><span>{t("Copy the ADIS folder (or its agent package) to that computer and install its Python requirements.")}</span></li>
        <li><span>{t("Download this network's sensor settings and save the file as .env in that folder.")}</span><button type="button" className="button secondary" onClick={() => { setDownloadError(null); downloadConfig(network).catch(error => setDownloadError(error instanceof Error ? error.message : t("Download failed."))); }}><Download size={14} /> {t("Agent config (.env)")}</button>{downloadError && <span className="notice error">{downloadError}</span>}</li>
        <li><span>{t("Ask the ADIS administrator for an ingest token and put it in the file as AGENT_TOKEN.")}</span></li>
        <li><span>{t("Start the sensor in that folder:")}</span><CopyCommand command="python -m apps.agent run" /></li>
      </ol>
    </div>}
    {failed && <div className="card-actions">
      <button className="button primary" disabled={retry.isPending} onClick={() => retry.mutate({ kind: "start_sensor", params: { network_id: network.id }, reason: t("Retry starting the sensor of network {name}", { name: network.name }) }, { onSuccess: created => setRetryId(created.id) })}><RefreshCw size={14} /> {t("Try again")}</button>
      {retry.error && <span className="notice error">{retry.error.message}</span>}
    </div>}
    {receiving
      ? <div className="setup-success"><CheckCircle2 size={28} aria-hidden /><div><h3>{t("Your network is connected")}</h3><p>{t("ADIS now learns what is normal for it. Follow its progress on the network's journey.")}</p></div><Link className="button primary large" href={`/networks/${network.id}`}>{t("Open the network journey")}</Link></div>
      : <p className="subtle-note">{t("You can leave this page: the network keeps connecting, and its page shows the progress.")} <Link href={`/networks/${network.id}`}>{t("Open the network")}</Link></p>}
  </div>;
}
