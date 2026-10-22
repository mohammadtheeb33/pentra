"use client";

import Link from "next/link";
import { DataTable, EmptyState, ErrorState, LoadingSkeleton, Pagination, Panel, ScoreDisplay, SeverityBadge, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import { shortId } from "@/lib/format";
import type { Threat } from "@/types/operator";

const columns: Column<Threat>[] = [
  { key: "type", label: "Threat type", render: row => row.threat_type },
  { key: "id", label: "Known threat", render: row => <Link href={`/threats/${row.id}`} className="mono">{shortId(row.id)}</Link> },
  { key: "host", label: "Host", render: row => row.host_id },
  { key: "cluster", label: "Cluster", render: row => <span className="mono">{shortId(row.cluster_id)}</span> },
  { key: "severity", label: "Severity", render: row => <SeverityBadge value={row.severity} /> },
  { key: "score", label: "Anomaly score", render: row => <ScoreDisplay value={row.anomaly_score} /> },
  { key: "first", label: "First seen", render: row => <TimestampDisplay value={row.first_seen} /> },
  { key: "last", label: "Last seen", render: row => <TimestampDisplay value={row.last_seen} /> },
];

export default function MemoryPage() {
  const data = usePage<Threat>("memory");
  return <div className="section-stack"><div className="notice warn"><strong>Memory aggregate unavailable.</strong> This repository stores a known-threat flag on threats and cluster assignments, but no Phase 5 encounter aggregate, fingerprint version, historical best action or success evidence. This page shows only persisted known threats. Historical observations do not authorize a current response.</div><Panel title="Known threat observations" action={<span className="subtle-note">Read only · source: PostgreSQL</span>}>{data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data?.items.length ? <><DataTable columns={columns} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState title="No known threat observations" />}</Panel></div>;
}
