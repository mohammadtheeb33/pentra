"use client";

import { DataTable, EmptyState, ErrorState, LoadingSkeleton, Pagination, Panel, StatusBadge, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import { type Translate, useI18n } from "@/lib/i18n";
import type { Agent } from "@/types/operator";

function columns(t: Translate): Column<Agent>[] {
  return [
    { key: "name", label: t("Agent"), render: row => <strong>{row.name}</strong> },
    { key: "host", label: t("Hostname"), render: row => <span className="mono">{row.hostname}</span> },
    { key: "os", label: t("OS"), render: row => row.os_type },
    { key: "version", label: t("Version"), render: row => row.version },
    { key: "status", label: t("Status"), render: row => <StatusBadge value={row.status} /> },
    { key: "first", label: t("First seen"), render: row => <TimestampDisplay value={row.first_seen} /> },
    { key: "last", label: t("Last seen"), render: row => <TimestampDisplay value={row.last_seen} /> },
  ];
}

export default function AgentsPage() {
  const { t } = useI18n();
  const data = usePage<Agent>("agents");
  return <div className="section-stack"><div className="notice info">{t("Agent status and last contact come from the registry. No heartbeat staleness threshold or per-agent event rate is configured in the current API.")}</div><Panel title={t("Registered agents")} action={<span className="subtle-note">{t("Most recent contact first")}</span>}>{data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data?.items.length ? <><DataTable columns={columns(t)} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState title={t("No agents registered")} />}</Panel></div>;
}
