"use client";

import { useQuery } from "@tanstack/react-query";
import { Cell, CartesianGrid, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import Link from "next/link";
import { useState } from "react";
import { EmptyState, ErrorState, HealthIndicator, LoadingSkeleton, MetricCard, Panel, ScoreDisplay, SeverityBadge, StatusBadge, TimestampDisplay } from "@/components/ui";
import { api, queryString } from "@/lib/api";
import { severityOrder } from "@/lib/format";
import type { Overview, Page, SystemStatus, Threat } from "@/types/operator";

const ranges = [{ value: 1, label: "1 hour" }, { value: 24, label: "24 hours" }, { value: 168, label: "7 days" }, { value: 720, label: "30 days" }];
const colors: Record<string, string> = { critical: "#ed6c74", high: "#eda063", medium: "#e4be66", low: "#59c9ad", info: "#89aae5" };

export default function OverviewPage() {
  const [range, setRange] = useState(24);
  const overview = useQuery({ queryKey: ["overview", range], queryFn: () => api<Overview>(`/overview?${queryString({ range_hours: range })}`), refetchInterval: 30000 });
  const threats = useQuery({ queryKey: ["recent-threats"], queryFn: () => api<Page<Threat>>("/threats?size=5"), refetchInterval: 30000 });
  const status = useQuery({ queryKey: ["status"], queryFn: () => api<SystemStatus>("/status"), refetchInterval: 30000 });
  const data = overview.data;
  const severity = severityOrder.map(name => ({ name, value: data?.severity[name] ?? 0 })).filter(item => item.value);
  const trend = (data?.event_trend ?? []).map(item => ({ ...item, label: new Date(item.at).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit" }) }));

  return <div className="section-stack">
    <div className="filter-bar"><span className="subtle-note">TIME RANGE</span><select aria-label="Dashboard time range" value={range} onChange={event => setRange(Number(event.target.value))}>{ranges.map(item => <option value={item.value} key={item.value}>{item.label}</option>)}</select><span className="subtle-note">Updates every 30 seconds · UTC data</span></div>
    {overview.isPending ? <LoadingSkeleton rows={4} /> : overview.isError ? <ErrorState message={overview.error.message} retry={() => overview.refetch()} /> : <>
      <div className="metric-grid">
        <MetricCard label="Security events" value={data?.events ?? 0} note="Received in range" tone="blue" />
        <MetricCard label="Open threats" value={data?.open_threats ?? 0} note="Open or investigating" tone="red" />
        <MetricCard label="Critical threats" value={data?.severity.critical ?? 0} note="Seen in range" tone="red" />
        <MetricCard label="Mean anomaly score" value={data?.mean_final_anomaly_score?.toFixed(3) ?? "—"} note="Final fused result" tone="amber" />
      </div>
      <div className="section-grid">
        <Panel title="Security events over time" action={<span className="subtle-note">Hourly · {ranges.find(item => item.value === range)?.label}</span>}>
          {trend.length ? <div className="chart-wrap"><ResponsiveContainer width="100%" height="100%"><LineChart data={trend} margin={{ top: 10, right: 16, left: -20, bottom: 0 }}><CartesianGrid stroke="#2a3b4d" strokeDasharray="3 6" vertical={false} /><XAxis dataKey="label" tick={{ fill: "#8fa1b7", fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={35} /><YAxis tick={{ fill: "#8fa1b7", fontSize: 10 }} axisLine={false} tickLine={false} /><Tooltip contentStyle={{ background: "#172638", border: "1px solid #33495f", borderRadius: 8 }} /><Line type="monotone" dataKey="count" stroke="#41d5c0" strokeWidth={2} dot={false} /></LineChart></ResponsiveContainer></div> : <EmptyState title="No events in range" />}
        </Panel>
        <Panel title="Threat severity"><div className="chart-wrap">{severity.length ? <ResponsiveContainer width="100%" height="100%"><PieChart><Pie data={severity} dataKey="value" nameKey="name" innerRadius="58%" outerRadius="82%" paddingAngle={4}>{severity.map(item => <Cell key={item.name} fill={colors[item.name]} />)}</Pie><Tooltip contentStyle={{ background: "#172638", border: "1px solid #33495f", borderRadius: 8 }} /></PieChart></ResponsiveContainer> : <EmptyState title="No threats in range" />}</div><div className="list-rows">{severity.map(item => <div className="mini-kpi" key={item.name}><SeverityBadge value={item.name} /><strong>{item.value}</strong></div>)}</div></Panel>
      </div>
      <div className="section-grid">
        <Panel title="Recent threats" action={<Link href="/threats" className="subtle-note">View all →</Link>}>
          {threats.isPending ? <LoadingSkeleton rows={4} /> : threats.isError ? <ErrorState message={threats.error.message} retry={() => threats.refetch()} /> : !threats.data?.items.length ? <EmptyState title="No threats recorded" /> : <div className="list-rows">{threats.data.items.map(threat => <div className="list-row" key={threat.id}><div><Link href={`/threats/${threat.id}`} className="mono">{threat.id.slice(0, 8)}</Link><small>{threat.host_id} · <ScoreDisplay value={threat.anomaly_score} label="Threat anomaly score" /></small></div><div><SeverityBadge value={threat.severity} /> <StatusBadge value={threat.status} /><small><TimestampDisplay value={threat.last_seen} /></small></div></div>)}</div>}
        </Panel>
        <Panel title="System health"><div className="list-rows">{Object.entries(status.data ?? {}).map(([name, value]) => <div className="mini-kpi" key={name}><span>{name.replaceAll("_", " ")}</span><HealthIndicator label="" value={value} /></div>)}</div>{status.isError && <ErrorState message={status.error.message} retry={() => status.refetch()} />}{status.isPending && <LoadingSkeleton rows={4} />}<p className="subtle-note">Unknown means this API does not measure the component. It does not imply healthy.</p></Panel>
      </div>
      <Panel title="Response outcomes"><div className="list-rows">{Object.entries(data?.response_outcomes ?? {}).length ? Object.entries(data?.response_outcomes ?? {}).map(([name, value]) => <div className="mini-kpi" key={name}><StatusBadge value={name} /><strong>{value}</strong></div>) : <EmptyState title="No responses in range" />}</div></Panel>
    </>}
  </div>;
}
