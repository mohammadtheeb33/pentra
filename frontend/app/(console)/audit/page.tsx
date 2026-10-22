"use client";

import { useState } from "react";
import { DataTable, EmptyState, ErrorState, FilterBar, LoadingSkeleton, Pagination, Panel, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import { shortId } from "@/lib/format";
import type { AuditEvent } from "@/types/operator";

const columns: Column<AuditEvent>[] = [
  { key: "time", label: "Timestamp", render: row => <TimestampDisplay value={row.timestamp} /> },
  { key: "actor", label: "Actor", render: row => <span className="mono">{row.actor}</span> },
  { key: "action", label: "Action", render: row => <strong>{row.action}</strong> },
  { key: "resource", label: "Resource", render: row => `${row.resource_type} · ${shortId(row.resource_id)}` },
  { key: "threat", label: "Threat", render: row => <span className="mono">{shortId(row.threat_id)}</span> },
  { key: "response", label: "Response", render: row => <span className="mono">{shortId(row.response_id)}</span> },
  { key: "trace", label: "Trace ID", render: row => <span className="mono">{shortId(row.trace_id)}</span> },
];

export default function AuditPage() {
  const [action, setAction] = useState("");
  const [actor, setActor] = useState("");
  const [responseId, setResponseId] = useState("");
  const data = usePage<AuditEvent>("audit", { action, actor, response_id: responseId });
  return <div className="section-stack"><div className="notice info">Audit records are read only. Sensitive state and metadata are excluded from this view.</div><Panel title="Audit journal"><FilterBar><input aria-label="Audit action" placeholder="Exact action" value={action} onChange={event => { setAction(event.target.value); data.resetPage(); }} /><input aria-label="Audit actor" placeholder="Exact actor" value={actor} onChange={event => { setActor(event.target.value); data.resetPage(); }} /><input aria-label="Audit response ID" placeholder="Response UUID" value={responseId} onChange={event => { setResponseId(event.target.value); data.resetPage(); }} /></FilterBar>{data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data?.items.length ? <><DataTable columns={columns} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState />}</Panel></div>;
}
