"use client";

import Link from "next/link";
import { useState } from "react";
import { DataTable, EmptyState, ErrorState, FilterBar, LoadingSkeleton, Pagination, Panel, ScoreDisplay, SearchInput, SeverityBadge, StatusBadge, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import type { Severity, Threat } from "@/types/operator";

const columns: Column<Threat>[] = [
  { key: "id", label: "Threat", render: row => <Link href={`/threats/${row.id}`} className="mono">{row.id.slice(0, 8)}</Link> },
  { key: "status", label: "Status", render: row => <StatusBadge value={row.status} /> },
  { key: "severity", label: "Severity", render: row => <SeverityBadge value={row.severity} /> },
  { key: "host", label: "Affected host", render: row => <span className="mono">{row.host_id}</span> },
  { key: "known", label: "Known", render: row => row.known_threat ? "Yes" : "No" },
  { key: "score", label: "Anomaly score", render: row => <ScoreDisplay value={row.anomaly_score} label="Threat anomaly score" /> },
  { key: "cluster", label: "Cluster", render: row => <span className="mono">{row.cluster_id?.slice(0, 8) ?? "—"}</span> },
  { key: "events", label: "Events", render: row => row.event_count },
  { key: "first", label: "First seen", render: row => <TimestampDisplay value={row.first_seen} /> },
  { key: "last", label: "Last seen", render: row => <TimestampDisplay value={row.last_seen} /> },
];

export default function ThreatsPage() {
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [known, setKnown] = useState("");
  const [host, setHost] = useState("");
  const [search, setSearch] = useState("");
  const [range, setRange] = useState("");
  const [cluster, setCluster] = useState("");
  const data = usePage<Threat>("threats", { status, severity, known, host, search, range_hours: range, cluster });
  const reset = () => data.resetPage();

  return <Panel title="Threat register" action={<span className="subtle-note">Most recently seen first · server paginated</span>}>
    <FilterBar>
      <SearchInput value={search} onChange={value => { setSearch(value); reset(); }} placeholder="Search host" />
      <select aria-label="Status filter" value={status} onChange={event => { setStatus(event.target.value); reset(); }}><option value="">All statuses</option>{["open", "investigating", "contained", "resolved", "false_positive"].map(item => <option key={item}>{item}</option>)}</select>
      <select aria-label="Severity filter" value={severity} onChange={event => { setSeverity(event.target.value); reset(); }}><option value="">All severities</option>{(["critical", "high", "medium", "low", "info"] satisfies Severity[]).map(item => <option key={item}>{item}</option>)}</select>
      <select aria-label="Known threat filter" value={known} onChange={event => { setKnown(event.target.value); reset(); }}><option value="">Known and unknown</option><option value="true">Known</option><option value="false">Unknown</option></select>
      <select aria-label="Time range" value={range} onChange={event => { setRange(event.target.value); reset(); }}><option value="">All time</option><option value="1">Last hour</option><option value="24">24 hours</option><option value="168">7 days</option><option value="720">30 days</option></select>
      <input aria-label="Exact host" placeholder="Exact host" value={host} onChange={event => { setHost(event.target.value); reset(); }} />
      <input aria-label="Cluster ID" placeholder="Cluster UUID" value={cluster} onChange={event => { setCluster(event.target.value); reset(); }} />
    </FilterBar>
    {data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data?.items.length ? <><DataTable columns={columns} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState />}
  </Panel>;
}
