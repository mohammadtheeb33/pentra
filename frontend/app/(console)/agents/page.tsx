"use client";

import { DataTable, EmptyState, ErrorState, LoadingSkeleton, Pagination, Panel, StatusBadge, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import type { Agent } from "@/types/operator";

const columns: Column<Agent>[] = [
  { key: "name", label: "Agent", render: row => <strong>{row.name}</strong> },
  { key: "host", label: "Hostname", render: row => <span className="mono">{row.hostname}</span> },
  { key: "os", label: "OS", render: row => row.os_type },
  { key: "version", label: "Version", render: row => row.version },
  { key: "status", label: "Status", render: row => <StatusBadge value={row.status} /> },
  { key: "first", label: "First seen", render: row => <TimestampDisplay value={row.first_seen} /> },
  { key: "last", label: "Last seen", render: row => <TimestampDisplay value={row.last_seen} /> },
];

export default function AgentsPage() {
  const data = usePage<Agent>("agents");
  return <div className="section-stack"><div className="notice info">Agent status and last contact come from the registry. No heartbeat staleness threshold or per-agent event rate is configured in the current API.</div><Panel title="Registered agents" action={<span className="subtle-note">Most recent contact first</span>}>{data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data?.items.length ? <><DataTable columns={columns} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState title="No agents registered" />}</Panel></div>;
}
