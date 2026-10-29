"use client";

import { Pause, Play, RotateCcw, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { DataTable, EmptyState, ErrorState, FilterBar, LoadingSkeleton, Pagination, Panel, SearchInput, SeverityBadge, TimestampDisplay, type Column } from "@/components/ui";
import { useLiveEvents, LIVE_BUFFER_LIMIT } from "@/hooks/use-live-events";
import { usePage } from "@/hooks/use-page";
import { type Translate, useI18n } from "@/lib/i18n";
import type { SecurityEvent, Severity } from "@/types/operator";

function columns(t: Translate): Column<SecurityEvent>[] {
  return [
    { key: "timestamp", label: t("Time"), render: row => <TimestampDisplay value={row.timestamp} /> },
    { key: "type", label: t("Event type"), render: row => <strong>{row.event_type}</strong> },
    { key: "severity", label: t("Severity"), render: row => <SeverityBadge value={row.severity} /> },
    { key: "host", label: t("Host"), render: row => <span className="mono">{row.host_id ?? "—"}</span> },
    { key: "source", label: t("Source"), render: row => <>{row.source_name}<small className="muted"> · {row.source_type}</small></> },
    { key: "src", label: t("Src IP"), render: row => <span className="mono">{row.src_ip ?? "—"}</span> },
    { key: "dst", label: t("Dst IP"), render: row => <span className="mono">{row.dst_ip ?? "—"}</span> },
    { key: "protocol", label: t("Protocol"), render: row => row.protocol ?? "—" },
  ];
}

export default function EventsPage() {
  const { t } = useI18n();
  const [mode, setMode] = useState<"live" | "history">("live");
  const [search, setSearch] = useState("");
  const [severity, setSeverity] = useState("");
  const [eventType, setEventType] = useState("");
  const [host, setHost] = useState("");
  const [source, setSource] = useState("");
  const live = useLiveEvents(true);
  const history = usePage<SecurityEvent>("events", { severity, event_type: eventType, host, source, search });

  const visible = useMemo(() => live.events.filter(row =>
    (!severity || row.severity === severity) &&
    (!eventType || row.event_type.toLowerCase().includes(eventType.toLowerCase())) &&
    (!host || row.host_id?.toLowerCase().includes(host.toLowerCase())) &&
    (!source || row.source_name.toLowerCase().includes(source.toLowerCase())) &&
    (!search || [row.event_type, row.host_id, row.src_ip, row.dst_ip].some(value => value?.toLowerCase().includes(search.toLowerCase()))),
  ), [live.events, severity, eventType, host, source, search]);

  return <div className="section-stack">
    <div className="notice info">{t("Live feed shows newly stored events. Historical events remain available through paginated search. The local live buffer is limited to {limit} events.", { limit: LIVE_BUFFER_LIMIT })}</div>
    {live.gap && <div className="notice warn">{t("The last live event is no longer available for replay. Check History for events missed while disconnected.")}</div>}
    <Panel title={t("Event stream")} action={<div className="graph-controls"><button className={`button ${mode === "live" ? "primary" : "secondary"}`} onClick={() => setMode("live")}>{t("Live")}</button><button className={`button ${mode === "history" ? "primary" : "secondary"}`} onClick={() => setMode("history")}>{t("History")}</button></div>}>
      <FilterBar>
        <SearchInput value={search} onChange={value => { setSearch(value); history.resetPage(); }} placeholder={t("Search host, type or address")} />
        <select aria-label={t("Severity filter")} value={severity} onChange={event => { setSeverity(event.target.value); history.resetPage(); }}><option value="">{t("All severities")}</option>{(["critical", "high", "medium", "low", "info"] satisfies Severity[]).map(value => <option key={value} value={value}>{t(value)}</option>)}</select>
        <input aria-label={t("Event type filter")} placeholder={t("Event type")} value={eventType} onChange={event => { setEventType(event.target.value); history.resetPage(); }} />
        <input aria-label={t("Host filter")} placeholder={t("Host")} value={host} onChange={event => { setHost(event.target.value); history.resetPage(); }} />
        <input aria-label={t("Source filter")} placeholder={t("Source")} value={source} onChange={event => { setSource(event.target.value); history.resetPage(); }} />
      </FilterBar>
      {mode === "live" && <div className="filter-bar"><span className={`badge ${live.connected ? "severity-low" : "severity-unknown"}`}>{live.connected ? t("Connected") : t("Reconnecting")}</span><span className="subtle-note">{t("{count} in local view", { count: live.events.length })}{live.pendingCount ? ` · ${t("{count} queued", { count: live.pendingCount })}` : ""}</span><button className="button secondary" onClick={live.togglePause}>{live.paused ? <Play size={14} /> : <Pause size={14} />}{live.paused ? t("Resume") : t("Pause")}</button><button className="button secondary" onClick={live.clear}><Trash2 size={14} />{t("Clear local view")}</button></div>}
      {mode === "live" ? visible.length ? <DataTable columns={columns(t)} rows={visible} rowKey={row => row.id} /> : <EmptyState title={t("Waiting for events")} description={t("New stored security events will appear here when the stream connects.")} /> : history.isPending ? <LoadingSkeleton /> : history.isError ? <ErrorState message={history.error.message} retry={() => history.refetch()} /> : history.data?.items.length ? <><DataTable columns={columns(t)} rows={history.data.items} rowKey={row => row.id} /><Pagination page={history.page} hasMore={history.data.has_more} onChange={history.updatePage} /></> : <EmptyState />}
      {mode === "history" && <div className="filter-bar"><button className="button secondary" onClick={() => history.refetch()}><RotateCcw size={14} />{t("Refresh history")}</button></div>}
    </Panel>
  </div>;
}
