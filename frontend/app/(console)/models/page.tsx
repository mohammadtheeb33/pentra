"use client";

import { DataTable, EmptyState, ErrorState, LoadingSkeleton, Pagination, Panel, StatusBadge, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import { shortId } from "@/lib/format";
import type { ModelVersion } from "@/types/operator";

const columns: Column<ModelVersion>[] = [
  { key: "name", label: "Model", render: row => <><strong>{row.model_name}</strong><small className="muted"> · {row.model_type}</small></> },
  { key: "version", label: "Version", render: row => <span className="mono">{row.version}</span> },
  { key: "status", label: "Status", render: row => <StatusBadge value={row.status} /> },
  { key: "active", label: "Active", render: row => row.is_active ? "Yes" : "No" },
  { key: "schema", label: "Feature schema", render: row => row.feature_schema_version },
  { key: "metrics", label: "Measured metrics", render: row => { const items = Object.entries(row.metrics); return items.length ? <span title={items.map(([key, value]) => `${key}: ${value}`).join(" · ")}>{items.slice(0, 3).map(([key, value]) => `${key} ${value.toFixed(3)}`).join(" · ")}{items.length > 3 ? ` · +${items.length - 3} more` : ""}</span> : <span className="muted">Unverified</span>; } },
  { key: "created", label: "Created", render: row => <TimestampDisplay value={row.created_at} /> },
];

export default function ModelsPage() {
  const data = usePage<ModelVersion>("models");
  return <div className="section-stack"><div className="notice info">Only recorded measurements are displayed. Model activation, retirement and rollback currently use the backend registry workflow; this console has no model mutation API.</div><Panel title="Registry versions" action={<span className="subtle-note">Private artifact paths are hidden</span>}>{data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data?.items.length ? <><DataTable columns={columns} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState title="No model versions found" />}</Panel><Panel title="Model detail"><p className="subtle-note">Training dataset and integrity information remain in the registry. The operator API exposes only safe numeric measurements and version metadata. Select a version in the backend registry workflow for lifecycle operations.</p>{data.data?.items.slice(0, 5).map(row => <div className="mini-kpi" key={row.id}><span>{row.model_name} · {row.version}</span><span className="mono">{shortId(row.id)}</span></div>)}</Panel></div>;
}
