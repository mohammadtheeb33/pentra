"use client";

import Link from "next/link";
import { DataTable, EmptyState, ErrorState, LoadingSkeleton, Pagination, Panel, ScoreDisplay, SeverityBadge, TimestampDisplay, type Column } from "@/components/ui";
import { usePage } from "@/hooks/use-page";
import { percent, shortId } from "@/lib/format";
import { type Translate, useI18n } from "@/lib/i18n";
import type { ContainmentAction, MemoryAggregate, Threat } from "@/types/operator";

const actionLabels: Record<ContainmentAction, string> = { rate_limit: "Rate limit", deploy_honeypot: "Honeypot", block: "Block", isolate: "Isolate" };

function memoryColumns(t: Translate): Column<MemoryAggregate>[] {
  return [
    { key: "fingerprint", label: t("Behavior fingerprint"), render: row => <span className="mono" title={row.fingerprint}>{row.fingerprint.slice(0, 12)}…</span> },
    { key: "scheme", label: t("Scheme"), render: row => `${row.fingerprint_type}/v${row.fingerprint_version}` },
    { key: "encounters", label: t("Encounters"), render: row => <span className="chips"><span className="chip">{t("verified")} <strong>{row.verified_threat_count}</strong></span><span className="chip">{t("false positive")} <strong>{row.false_positive_count}</strong></span></span> },
    { key: "best", label: t("Best action"), render: row => row.best_action ? <span className="badge severity-info">{t(actionLabels[row.best_action])}</span> : <span className="muted">{t("Insufficient evidence")}</span> },
    { key: "outcomes", label: t("Verified outcomes per action"), render: row => <div className="memory-actions">{(Object.keys(actionLabels) as ContainmentAction[]).map(action => <span key={action} title={t("{successes} of {samples} verified successes", { successes: row.actions[action].successes, samples: row.actions[action].samples })}>{t(actionLabels[action])}<strong>{row.actions[action].samples ? percent(row.actions[action].successes, row.actions[action].samples) : "—"}</strong></span>)}</div> },
    { key: "last", label: t("Last seen"), render: row => <TimestampDisplay value={row.last_seen} /> },
    { key: "revision", label: t("Revision"), render: row => <span className="mono">{row.revision}</span> },
  ];
}

function knownColumns(t: Translate): Column<Threat>[] {
  return [
    { key: "type", label: t("Threat type"), render: row => row.threat_type },
    { key: "id", label: t("Known threat"), render: row => <Link href={`/threats/${row.id}`} className="mono">{shortId(row.id)}</Link> },
    { key: "host", label: t("Host"), render: row => row.host_id },
    { key: "cluster", label: t("Cluster"), render: row => <span className="mono">{shortId(row.cluster_id)}</span> },
    { key: "severity", label: t("Severity"), render: row => <SeverityBadge value={row.severity} /> },
    { key: "score", label: t("Anomaly score"), render: row => <ScoreDisplay value={row.anomaly_score} /> },
    { key: "first", label: t("First seen"), render: row => <TimestampDisplay value={row.first_seen} /> },
    { key: "last", label: t("Last seen"), render: row => <TimestampDisplay value={row.last_seen} /> },
  ];
}

export default function MemoryPage() {
  const { t } = useI18n();
  const memory = usePage<MemoryAggregate>("memory/aggregates");
  const known = usePage<Threat>("memory");
  return <div className="section-stack">
    <div className="notice warn">{t("Immune memory is advisory context. It learns only from threats an analyst classified as resolved or false positive, and it never authorizes a response: every Phase 4 gate still applies.")}</div>
    <Panel title={t("Learned behavior memory")} action={<span className="subtle-note">{t("Phase 5 aggregates · read only")}</span>}>
      {memory.isPending ? <LoadingSkeleton /> : memory.isError ? <ErrorState message={memory.error.message} retry={() => memory.refetch()} /> : memory.data.items.length ? <><DataTable columns={memoryColumns(t)} rows={memory.data.items} rowKey={row => row.id} /><Pagination page={memory.page} hasMore={memory.data.has_more} onChange={memory.updatePage} /></> : <EmptyState title={t("No learned memory yet")} description={t("Memory forms after threats are classified as resolved or false positive. No classified encounter is stored yet.")} />}
    </Panel>
    <Panel title={t("Known threat observations")} action={<span className="subtle-note">{t("Threats flagged as known")}</span>}>
      {known.isPending ? <LoadingSkeleton /> : known.isError ? <ErrorState message={known.error.message} retry={() => known.refetch()} /> : known.data.items.length ? <><DataTable columns={knownColumns(t)} rows={known.data.items} rowKey={row => row.id} /><Pagination page={known.page} hasMore={known.data.has_more} onChange={known.updatePage} /></> : <EmptyState title={t("No known threat observations")} description={t("No stored threat is marked known by an analyst or by memory recognition.")} />}
    </Panel>
  </div>;
}
