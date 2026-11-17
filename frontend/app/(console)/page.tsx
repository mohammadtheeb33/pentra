"use client";

import { useQuery } from "@tanstack/react-query";
import { Activity, AlertTriangle, Gauge, ShieldAlert, ShieldCheck, ShieldQuestion, Siren, Zap } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { DistributionBars, EmptyState, ErrorState, HealthIndicator, LevelBadge, LoadingSkeleton, MetricCard, Panel, ScoreBar, Segmented, SeverityBadge, StatusBadge, TimestampDisplay } from "@/components/ui";
import { ConnectThisDevice } from "@/features/control/connect-device";
import { useCanManage } from "@/features/control/hooks";
import { NeedsAttention, NetworkSummaries } from "@/features/home/attention";
import { useActiveNetworks } from "@/features/networks/network-context";
import { useWorkspace } from "@/features/workspaces/workspace-provider";
import { api, queryString } from "@/lib/api";
import { useChartTheme } from "@/lib/chart-theme";
import { ago, count, fillHours, levelOrder, percent, rangeCovering, score, shortId } from "@/lib/format";
import { type Translate, useI18n } from "@/lib/i18n";
import type { AnomalyResult, Overview, Page, SystemStatus, Threat } from "@/types/operator";

const rangeOptions = [{ value: 1, label: "1 hour" }, { value: 24, label: "24 hours" }, { value: 168, label: "7 days" }, { value: 720, label: "30 days" }];
const detectorLabels = { isolation_forest: "Isolation Forest", autoencoder: "Autoencoder", statistical: "Statistical", final: "Fused final" } as const;

function bucketLabel(at: string, range: number): string {
  const date = new Date(at);
  return range > 24
    ? date.toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit" })
    : date.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

type Posture = { tone: "calm" | "elevated" | "alert" | "idle"; title: string; detail: string };

function posture(data: Overview, t: Translate): Posture {
  const levels = data.detection_levels;
  const severe = (levels.critical ?? 0) + (levels.high ?? 0);
  if (!data.events && !data.anomalies) return { tone: "idle", title: t("No activity in this window"), detail: t("No events or detections were stored in the selected time range.") };
  if ((levels.critical ?? 0) > 0 || data.open_threats > 0 || severe > 0) {
    return data.open_threats
      ? { tone: "alert", title: t("Elevated threat activity"), detail: t("{severe} high or critical detections and {threats} open threats in this window. Review the detections and open threats.", { severe: count(severe), threats: count(data.open_threats) }) }
      : { tone: "alert", title: t("Elevated threat activity"), detail: t("{severe} high or critical detections in this window. Review the detections.", { severe: count(severe) }) };
  }
  if ((levels.medium ?? 0) > 0) return { tone: "elevated", title: t("Watch: medium-level detections"), detail: t("{count} medium detections; no high or critical activity.", { count: count(levels.medium ?? 0) }) };
  return { tone: "calm", title: t("Normal operation"), detail: t("{count} events processed with no detections at medium level or above.", { count: count(data.events) }) };
}

/** A workspace without networks: one clear first step instead of an empty dashboard. */
function FirstNetwork({ onConnected, onFinished }: { onConnected: () => void; onFinished: () => void }) {
  const { t } = useI18n();
  const { workspace } = useWorkspace();
  const canManage = useCanManage() && workspace?.role === "admin";
  return <div className="section-stack onboarding">
    <section className="onboarding-hero">
      <p className="eyebrow">{t("GET STARTED")}</p>
      <h2>{t("Protect your home network in one step")}</h2>
      <p>{t("This workspace has no network yet. Connect the network this computer is on: ADIS learns what is normal for it and alerts you when something is not.")}</p>
      <ol className="onboarding-steps">
        <li><strong>1</strong><span>{t("ADIS detects your network")}</span></li>
        <li><strong>2</strong><span>{t("You confirm it is yours")}</span></li>
        <li><strong>3</strong><span>{t("Its data appears here, for you only")}</span></li>
      </ol>
      {canManage && <div className="card-actions"><Link className="button primary large" href="/setup">{t("Set up your first network")}</Link><span className="subtle-note">{t("Step by step, for a company network or another source.")}</span></div>}
    </section>
    <ConnectThisDevice onConnected={onConnected} onFinished={onFinished} />
    <p className="subtle-note">{t("Router logs, NetFlow, another computer or files?")} <Link href="/setup">{t("Other ways to connect")}</Link></p>
  </div>;
}

export default function OverviewPage() {
  const { t } = useI18n();
  const { workspace } = useWorkspace();
  const networks = useActiveNetworks(workspace?.kind !== "lab");
  const [connecting, setConnecting] = useState(false);
  const ranges = rangeOptions.map(option => ({ ...option, label: t(option.label) }));
  const [range, setRange] = useState(24);
  const chart = useChartTheme();
  const overview = useQuery({ queryKey: ["overview", range], queryFn: ({ signal }) => api<Overview>(`/overview?${queryString({ range_hours: range })}`, { signal }), refetchInterval: 30000 });
  const threats = useQuery({ queryKey: ["recent-threats"], queryFn: ({ signal }) => api<Page<Threat>>("/threats?size=5", { signal }), refetchInterval: 30000 });
  const detections = useQuery({ queryKey: ["recent-detections"], queryFn: ({ signal }) => api<Page<AnomalyResult>>("/anomalies?size=6", { signal }), refetchInterval: 30000 });
  const status = useQuery({ queryKey: ["status"], queryFn: () => api<SystemStatus>("/status"), refetchInterval: 30000 });
  const data = overview.data;
  const rangeLabel = ranges.find(item => item.value === range)?.label ?? "";
  const covering = data ? rangeCovering(data.latest_event_at, rangeOptions.map(item => item.value)) : null;
  const eventTrend = data?.event_trend.length ? fillHours(data.event_trend, range).map(item => ({ ...item, label: bucketLabel(item.at, range) })) : [];
  const anomalyTrend = data?.anomaly_trend.length ? fillHours(data.anomaly_trend, range).map(item => ({ ...item, label: bucketLabel(item.at, range) })) : [];
  const levelRows = levelOrder.map(level => ({ key: level, label: <LevelBadge value={level === "unleveled" ? null : level} />, value: data?.detection_levels[level] ?? 0, color: chart.level(level) })).filter(row => row.value > 0);
  const severeCount = (data?.detection_levels.critical ?? 0) + (data?.detection_levels.high ?? 0);
  const alertCount = severeCount + (data?.detection_levels.medium ?? 0);
  const detectorRows = (Object.keys(detectorLabels) as (keyof typeof detectorLabels)[]).filter(key => data?.detector_means[key] !== null && data?.detector_means[key] !== undefined).map(key => ({ key, label: t(detectorLabels[key]), value: data?.detector_means[key] ?? 0, color: key === "final" ? chart.series : chart.secondary, title: t("Mean {detector} score in range: {score}", { detector: t(detectorLabels[key]), score: score(data?.detector_means[key]) }) }));
  const state = data ? posture(data, t) : null;
  const PostureIcon = state?.tone === "alert" ? ShieldAlert : state?.tone === "idle" ? ShieldQuestion : ShieldCheck;

  // Stay on the connection steps until the operator opens the dashboard.
  if (workspace && workspace.kind !== "lab" && (workspace.networks === 0 || connecting)) {
    return <FirstNetwork onConnected={() => setConnecting(true)} onFinished={() => setConnecting(false)} />;
  }

  const homeNetworks = networks.data?.items ?? [];
  return <div className="section-stack">
    {homeNetworks.length > 0 && <div className="section-grid home-first">
      <NeedsAttention networks={homeNetworks} />
      <NetworkSummaries networks={homeNetworks} />
    </div>}
    <div className="toolbar">
      <div className="toolbar-group"><Segmented label={t("Dashboard time range")} value={range} options={ranges} onChange={setRange} /></div>
      <span className="subtle-note"><span className="live-dot" /> {t("Refreshes every 30 seconds · aggregated in PostgreSQL")}</span>
    </div>
    {overview.isPending ? <LoadingSkeleton rows={6} /> : overview.isError ? <ErrorState message={overview.error.message} retry={() => overview.refetch()} /> : data && state && <>
      <section className={`posture ${state.tone}`} aria-label={t("Security posture")}>
        <span className="posture-icon"><PostureIcon size={24} /></span>
        <div><h2>{state.title}</h2><p>{state.detail}</p></div>
        <div className="posture-meta"><span>{t("Newest event")} <strong>{ago(data.latest_event_at, undefined, t)}</strong></span><span>{t("Newest detection")} <strong>{ago(data.latest_anomaly_at, undefined, t)}</strong></span></div>
      </section>
      {state.tone === "idle" && data.latest_event_at && <div className="notice info empty-hint"><span>{t("The newest stored event is from")} <TimestampDisplay value={data.latest_event_at} />. {t("The pipeline is not currently receiving telemetry, or it is outside the {range} window.", { range: rangeLabel })}</span>{covering && covering !== range && <button className="button secondary" onClick={() => setRange(covering)}>{t("Show {range}", { range: ranges.find(item => item.value === covering)?.label ?? "" })}</button>}</div>}
      <div className="metric-grid five">
        <MetricCard label={t("Security events")} value={data.events} note={t("By event time · last {range}", { range: rangeLabel })} tone="blue" icon={Activity} />
        <MetricCard label={t("Detections")} value={data.anomalies} note={t("By detection time · {alerts} medium+ · {degraded} degraded", { alerts: count(alertCount), degraded: count(data.degraded_anomalies) })} tone="accent" icon={Zap} />
        <MetricCard label={t("High + critical")} value={severeCount} note={t("{share} of detections", { share: percent(severeCount, data.anomalies) })} tone="red" icon={Siren} />
        <MetricCard label={t("Open threats")} value={data.open_threats} note={t("Open or investigating")} tone="orange" icon={AlertTriangle} />
        <MetricCard label={t("Mean fused score")} value={score(data.mean_final_anomaly_score)} note={t("Final ensemble score, 0 to 1")} tone="amber" icon={Gauge} />
      </div>
      <div className="section-grid">
        <Panel title={t("Security events over time")} action={<span className="subtle-note">{t("Hourly · {range}", { range: rangeLabel })}</span>}>
          {eventTrend.length ? <div className="chart-wrap tall"><ResponsiveContainer width="100%" height="100%"><AreaChart data={eventTrend} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}><defs><linearGradient id="events-fill" x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={chart.series} stopOpacity={0.32} /><stop offset="100%" stopColor={chart.series} stopOpacity={0} /></linearGradient></defs><CartesianGrid stroke={chart.grid} strokeDasharray="3 6" vertical={false} /><XAxis dataKey="label" tick={chart.tick} axisLine={false} tickLine={false} minTickGap={40} /><YAxis tick={chart.tick} axisLine={false} tickLine={false} allowDecimals={false} /><Tooltip {...chart.tooltip} cursor={{ stroke: chart.axis, strokeDasharray: "3 3" }} formatter={value => [count(Number(value)), t("Events")]} /><Area type="monotone" dataKey="count" name={t("Events")} stroke={chart.series} strokeWidth={2} fill="url(#events-fill)" activeDot={{ r: 4, strokeWidth: 2, stroke: chart.tooltipBg }} /></AreaChart></ResponsiveContainer></div> : <EmptyState title={t("No events in range")} description={t("Select a longer range or start a telemetry agent.")} />}
        </Panel>
        <Panel title={t("Detection levels")} action={<Link href="/detections" className="subtle-note">{t("Open detections")} <span className="arrow">→</span></Link>}>
          {levelRows.length ? <><DistributionBars rows={levelRows} /><p className="subtle-note">{t("Levels come from dynamic per-host thresholds (low 0.3, medium 0.5, high 0.7, critical 0.9). Unleveled results predate dynamic levels.")}</p></> : <EmptyState title={t("No detections in range")} />}
        </Panel>
      </div>
      <div className="grid-3">
        <Panel title={t("Detections per hour")} action={<span className="subtle-note">{rangeLabel}</span>}>
          {anomalyTrend.length ? <div className="chart-wrap"><ResponsiveContainer width="100%" height="100%"><BarChart data={anomalyTrend} margin={{ top: 8, right: 4, left: -18, bottom: 0 }}><CartesianGrid stroke={chart.grid} strokeDasharray="3 6" vertical={false} /><XAxis dataKey="label" tick={chart.tick} axisLine={false} tickLine={false} minTickGap={30} /><YAxis tick={chart.tick} axisLine={false} tickLine={false} allowDecimals={false} /><Tooltip {...chart.tooltip} formatter={(value, _name, item) => [Number(value) ? t("{count} · mean {mean} · max {max}", { count: count(Number(value)), mean: score(item.payload.mean_score), max: score(item.payload.max_score) }) : "0", t("Detections")]} /><Bar dataKey="count" name={t("Detections")} fill={chart.series} radius={[4, 4, 0, 0]} maxBarSize={22} /></BarChart></ResponsiveContainer></div> : <EmptyState title={t("No detections in range")} />}
        </Panel>
        <Panel title={t("Detector mean scores")} action={<span className="subtle-note">{t("0 to 1")}</span>}>
          {detectorRows.length ? <><DistributionBars rows={detectorRows} max={1} format={value => value.toFixed(3)} /><p className="subtle-note">{t("Mean component scores of the ensemble in this window. A missing detector is omitted rather than shown as zero.")}</p></> : <EmptyState title={t("No detector scores in range")} />}
        </Panel>
        <Panel title={t("Most active hosts")} action={<span className="subtle-note">{t("By detections")}</span>}>
          {data.top_hosts.length ? <div>{data.top_hosts.map(host => <div className="host-row" key={host.host_id}><Link href={`/detections?host=${encodeURIComponent(host.host_id)}`} className="mono">{host.host_id}</Link><strong className="mono">{count(host.anomalies)}</strong><small>{t("Peak score {score} · last {age}", { score: score(host.max_score), age: ago(host.last_at, undefined, t) })}</small></div>)}</div> : <EmptyState title={t("No hosts with detections")} />}
        </Panel>
      </div>
      <div className="grid-3">
        <Panel title={t("Recent detections")} action={<Link href="/detections" className="subtle-note">{t("View all")} <span className="arrow">→</span></Link>}>
          {detections.isPending ? <LoadingSkeleton rows={4} /> : detections.isError ? <ErrorState message={detections.error.message} retry={() => detections.refetch()} /> : !detections.data.items.length ? <EmptyState title={t("No detections recorded")} /> : <div className="list-rows">{detections.data.items.map(item => <div className="list-row" key={item.id}><div><span className="mono">{item.host_id}</span><small><TimestampDisplay value={item.created_at} /></small></div><div><LevelBadge value={item.detection_level} /><small><ScoreBar value={item.final_score} level={item.detection_level} label={t("Final fused score")} /></small></div></div>)}</div>}
        </Panel>
        <Panel title={t("Recent threats")} action={<Link href="/threats" className="subtle-note">{t("View all")} <span className="arrow">→</span></Link>}>
          {threats.isPending ? <LoadingSkeleton rows={4} /> : threats.isError ? <ErrorState message={threats.error.message} retry={() => threats.refetch()} /> : !threats.data.items.length ? <EmptyState title={t("No threats recorded")} description={t("A threat opens when a detection reaches the configured level.")} /> : <div className="list-rows">{threats.data.items.map(threat => <div className="list-row" key={threat.id}><div><Link href={`/threats/${threat.id}`} className="mono">{shortId(threat.id)}</Link><small>{threat.host_id} · {t("score")} {score(threat.anomaly_score)}</small></div><div><SeverityBadge value={threat.severity} /> <StatusBadge value={threat.status} /><small><TimestampDisplay value={threat.last_seen} /></small></div></div>)}</div>}
        </Panel>
        <Panel title={t("System health")}>
          {status.isPending ? <LoadingSkeleton rows={4} /> : status.isError ? <ErrorState message={status.error.message} retry={() => status.refetch()} /> : <div className="list-rows">{Object.entries(status.data).map(([name, value]) => <div className="mini-kpi" key={name}><span>{t(name.replaceAll("_", " "))}</span><HealthIndicator label="" value={value} /></div>)}</div>}
          <p className="subtle-note">{t("Unknown means this API does not measure the component. It does not imply healthy.")}</p>
          <div className="chips">{Object.entries(data.response_outcomes).length ? Object.entries(data.response_outcomes).map(([name, value]) => <span className="chip" key={name}>{t(name)} <strong>{value}</strong></span>) : <span className="chip">{t("No responses in range")}</span>}</div>
        </Panel>
      </div>
    </>}
  </div>;
}
