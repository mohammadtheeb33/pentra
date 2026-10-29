"use client";

import { useState } from "react";
import { DataTable, EmptyState, ErrorState, FilterBar, LoadingSkeleton, Pagination, Panel, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import { shortId } from "@/lib/format";
import { type Translate, useI18n } from "@/lib/i18n";
import type { AuditEvent } from "@/types/operator";

function columns(t: Translate): Column<AuditEvent>[] {
  return [
    { key: "time", label: t("Timestamp"), render: row => <TimestampDisplay value={row.timestamp} /> },
    { key: "actor", label: t("Actor"), render: row => <span className="mono">{row.actor}</span> },
    { key: "action", label: t("Action"), render: row => <strong>{row.action}</strong> },
    { key: "resource", label: t("Resource"), render: row => `${row.resource_type} · ${shortId(row.resource_id)}` },
    { key: "threat", label: t("Threat"), render: row => <span className="mono">{shortId(row.threat_id)}</span> },
    { key: "response", label: t("Response"), render: row => <span className="mono">{shortId(row.response_id)}</span> },
    { key: "trace", label: t("Trace ID"), render: row => <span className="mono">{shortId(row.trace_id)}</span> },
  ];
}

export default function AuditPage() {
  const { t } = useI18n();
  const [action, setAction] = useState("");
  const [actor, setActor] = useState("");
  const [responseId, setResponseId] = useState("");
  const data = usePage<AuditEvent>("audit", { action, actor, response_id: responseId });
  return <div className="section-stack"><div className="notice info">{t("Audit records are read only. Sensitive state and metadata are excluded from this view.")}</div><Panel title={t("Audit journal")}><FilterBar><input aria-label={t("Audit action")} placeholder={t("Exact action")} value={action} onChange={event => { setAction(event.target.value); data.resetPage(); }} /><input aria-label={t("Audit actor")} placeholder={t("Exact actor")} value={actor} onChange={event => { setActor(event.target.value); data.resetPage(); }} /><input aria-label={t("Audit response ID")} placeholder={t("Response UUID")} value={responseId} onChange={event => { setResponseId(event.target.value); data.resetPage(); }} /></FilterBar>{data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data?.items.length ? <><DataTable columns={columns(t)} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState />}</Panel></div>;
}
