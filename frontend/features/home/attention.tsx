"use client";

import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, ArrowRight, CheckCircle2, Hourglass, PlayCircle, Radio } from "lucide-react";
import Link from "next/link";
import { Panel } from "@/components/ui";
import { JOB_LABELS, useControlOverview } from "@/features/control/hooks";
import { currentStation, JourneyTimeline, useJourney } from "@/features/detection/journey";
import { daysLeft, type Move, STATIONS } from "@/features/detection/model";
import { sensorOf, useNetworkDetail } from "@/features/networks/network-card";
import { api } from "@/lib/api";
import { count } from "@/lib/format";
import { type Translate, useI18n } from "@/lib/i18n";
import type { NetworkProfile, Page, ResponseAction } from "@/types/operator";

/** At most this many networks get live cards on the Overview (the rest are one click away). */
export const HOME_NETWORKS = 6;

/** One line describing where a network stands. */
function standing(move: Move | null, t: Translate): string {
  if (!move) return t("Loading…");
  if (move.type === "done") return t("Protected");
  if (move.type === "blocked") return t("Needs attention");
  if (move.type === "act") return t("Ready: {step}", { step: t(JOB_LABELS[move.job]) });
  const left = daysLeft(move.remainingDays);
  if (move.reason === "job_running") return t("Working on it");
  return left === null ? t("Waiting for more data") : t("About {left} days left", { left });
}

/** An attention item when a network's next step is the operator's. */
function NetworkAttention({ network }: { network: NetworkProfile }) {
  const { t } = useI18n();
  const { move } = useJourney(network.id);
  if (!move || (move.type !== "act" && move.type !== "blocked")) return null;
  const Icon = move.type === "blocked" ? AlertTriangle : PlayCircle;
  const text = move.type === "blocked"
    ? t("{network}: {job} failed and needs attention", { network: network.name, job: t(JOB_LABELS[move.job.kind]) })
    : t("{network} is ready: {step}", { network: network.name, step: t(JOB_LABELS[move.job]) });
  return <li className={`attention-item ${move.type}`}><Icon size={18} aria-hidden /><span className="grow">{text}</span><Link className="button secondary" href={`/networks/${network.id}`}>{t("Open")} <ArrowRight size={14} className="flip-rtl" /></Link></li>;
}

/** What needs the operator now: each network's next step, stopped sensors, approvals. */
export function NeedsAttention({ networks }: { networks: NetworkProfile[] }) {
  const { t } = useI18n();
  const overview = useControlOverview();
  const worker = overview.data?.workers.find(item => item.online) ?? overview.data?.workers[0];
  const approvals = useQuery({
    queryKey: ["responses", "pending-approval"],
    queryFn: ({ signal }) => api<Page<ResponseAction>>("/responses?status=pending_approval&size=20", { signal }),
    refetchInterval: 30000,
  });
  const shown = networks.slice(0, HOME_NETWORKS);
  const exited = networks.filter(network => {
    const sensor = sensorOf(worker, network.id);
    return network.deployment === "this_host" && sensor && !sensor.running && !sensor.stopped;
  });
  const waiting = approvals.data?.items.length ?? 0;
  return <Panel title={t("Needs your attention")}>
    <ul className="attention-list">
      {waiting > 0 && <li className="attention-item act"><CheckCircle2 size={18} aria-hidden /><span className="grow">{t("{count} responses await approval", { count: approvals.data?.has_more ? `${waiting}+` : count(waiting) })}</span><Link className="button secondary" href="/responses">{t("Review")} <ArrowRight size={14} className="flip-rtl" /></Link></li>}
      {exited.map(network => <li key={`sensor-${network.id}`} className="attention-item blocked"><Radio size={18} aria-hidden /><span className="grow">{t("The sensor of {network} stopped unexpectedly", { network: network.name })}</span><Link className="button secondary" href={`/networks/${network.id}?tab=sensors`}>{t("Open")} <ArrowRight size={14} className="flip-rtl" /></Link></li>)}
      {shown.map(network => <NetworkAttention key={network.id} network={network} />)}
    </ul>
    <p className="attention-empty"><CheckCircle2 size={16} aria-hidden /> {t("Nothing needs you right now. Each network continues on its own.")}</p>
  </Panel>;
}

/** A network's card: where it is on its journey, its sensor, its recent events. */
function NetworkSummary({ network }: { network: NetworkProfile }) {
  const { t } = useI18n();
  const { state, move } = useJourney(network.id);
  const detail = useNetworkDetail(network.id, 30000);
  const index = state.data ? currentStation(state.data) : 0;
  const station = STATIONS[Math.min(index, STATIONS.length - 1)];
  const Icon = move?.type === "wait" ? Hourglass : move?.type === "blocked" ? AlertTriangle : move?.type === "done" ? CheckCircle2 : PlayCircle;
  return <Link href={`/networks/${network.id}`} className={`network-summary ${move?.type ?? ""}`}>
    <header><strong className="mono">{network.name}</strong><span className="subtle-note">{t("{count} events, last hour", { count: count(detail.data?.events.last_hour ?? 0) })}</span></header>
    {state.data && <JourneyTimeline state={state.data} compact />}
    <p className="network-summary-step"><Icon size={15} aria-hidden /> <span><b>{index >= STATIONS.length ? t("Active protection") : t(station.label)}</b> · {standing(move, t)}</span></p>
  </Link>;
}

/** The workspace's networks at a glance. */
export function NetworkSummaries({ networks }: { networks: NetworkProfile[] }) {
  const { t } = useI18n();
  return <Panel title={t("Your networks")} action={<Link href="/networks" className="subtle-note">{networks.length > HOME_NETWORKS ? t("All {count} networks", { count: networks.length }) : t("Manage networks")} <span className="arrow">→</span></Link>}>
    <div className="network-summaries">{networks.slice(0, HOME_NETWORKS).map(network => <NetworkSummary key={network.id} network={network} />)}</div>
  </Panel>;
}
