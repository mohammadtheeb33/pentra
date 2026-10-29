"use client";

import Link from "next/link";
import { useState } from "react";
import { DataTable, EmptyState, ErrorState, FilterBar, LoadingSkeleton, Pagination, Panel, ScoreDisplay, SearchInput, SeverityBadge, StatusBadge, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import { type Translate, useI18n } from "@/lib/i18n";
import type { Severity, Threat } from "@/types/operator";

function columns(t: Translate): Column<Threat>[] {
  return [
    { key: "id", label: t("Threat"), render: row => <Link href={`/threats/${row.id}`} className="mono">{row.id.slice(0, 8)}</Link> },
    { key: "status", label: t("Status"), render: row => <StatusBadge value={row.status} /> },
    { key: "severity", label: t("Severity"), render: row => <SeverityBadge value={row.severity} /> },
    { key: "host", label: t("Affected host"), render: row => <span className="mono">{row.host_id}</span> },
    { key: "known", label: t("Known"), render: row => row.known_threat ? t("Yes") : t("No") },
    { key: "score", label: t("Anomaly score"), render: row => <ScoreDisplay value={row.anomaly_score} label={t("Threat anomaly score")} /> },
    { key: "cluster", label: t("Cluster"), render: row => <span className="mono">{row.cluster_id?.slice(0, 8) ?? "—"}</span> },
    { key: "events", label: t("Events"), render: row => row.event_count },
    { key: "first", label: t("First seen"), render: row => <TimestampDisplay value={row.first_seen} /> },
    { key: "last", label: t("Last seen"), render: row => <TimestampDisplay value={row.last_seen} /> },
  ];
}

export default function ThreatsPage() {
  const { t } = useI18n();
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [known, setKnown] = useState("");
  const [host, setHost] = useState("");
  const [search, setSearch] = useState("");
  const [range, setRange] = useState("");
  const [cluster, setCluster] = useState("");
  const data = usePage<Threat>("threats", { status, severity, known, host, search, range_hours: range, cluster });
  const reset = () => data.resetPage();

  return <Panel title={t("Threat register")} action={<span className="subtle-note">{t("Most recently seen first · server paginated")}</span>}>
    <FilterBar>
      <SearchInput value={search} onChange={value => { setSearch(value); reset(); }} placeholder={t("Search host")} />
      <select aria-label={t("Status filter")} value={status} onChange={event => { setStatus(event.target.value); reset(); }}><option value="">{t("All statuses")}</option>{["open", "investigating", "contained", "resolved", "false_positive"].map(item => <option key={item} value={item}>{t(item)}</option>)}</select>
      <select aria-label={t("Severity filter")} value={severity} onChange={event => { setSeverity(event.target.value); reset(); }}><option value="">{t("All severities")}</option>{(["critical", "high", "medium", "low", "info"] satisfies Severity[]).map(item => <option key={item} value={item}>{t(item)}</option>)}</select>
      <select aria-label={t("Known threat filter")} value={known} onChange={event => { setKnown(event.target.value); reset(); }}><option value="">{t("Known and unknown")}</option><option value="true">{t("Known")}</option><option value="false">{t("Unknown")}</option></select>
      <select aria-label={t("Time range")} value={range} onChange={event => { setRange(event.target.value); reset(); }}><option value="">{t("All time")}</option><option value="1">{t("Last hour")}</option><option value="24">{t("24 hours")}</option><option value="168">{t("7 days")}</option><option value="720">{t("30 days")}</option></select>
      <input aria-label={t("Exact host")} placeholder={t("Exact host")} value={host} onChange={event => { setHost(event.target.value); reset(); }} />
      <input aria-label={t("Cluster ID")} placeholder={t("Cluster UUID")} value={cluster} onChange={event => { setCluster(event.target.value); reset(); }} />
    </FilterBar>
    {data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data?.items.length ? <><DataTable columns={columns(t)} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState />}
  </Panel>;
}
