"use client";

import { useQuery } from "@tanstack/react-query";
import { Archive, CheckCircle2, History, RotateCw } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { DataTable, EmptyState, ErrorState, LoadingSkeleton, Pagination, Panel, StatusBadge, TimestampDisplay, type Column } from "@/components/ui";
import { useCanManage, useCreateJob } from "@/features/control/hooks";
import { ReasonDialog } from "@/features/control/jobs";
import { usePage } from "@/hooks/use-page";
import { api } from "@/lib/api";
import { count } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { ModelEvent, ModelVersion } from "@/types/operator";

const metricLabels: Record<string, string> = { count: "samples", score_mean: "mean score", score_p95: "p95 score", threshold: "threshold", reconstruction_threshold: "recon. threshold", predicted_anomaly_ratio: "flagged share" };

function metricValue(key: string, value: number): string {
  if (key.endsWith("count")) return count(value);
  if (key.endsWith("ratio")) return `${(value * 100).toFixed(1)}%`;
  return value.toFixed(3);
}

function metricSummary(metrics: Record<string, number>, limit = 3): string {
  const items = Object.entries(metrics);
  return items.slice(0, limit).map(([key, value]) => `${key} ${metricValue(key, value)}`).join(" · ") + (items.length > limit ? ` · +${items.length - limit}` : "");
}

/** Prefer the held-out test split; fall back to whatever split was recorded. */
function headlineMetrics(metrics: Record<string, number>): { split: string; items: [string, number][] } {
  const entries = Object.entries(metrics);
  const split = entries.some(([key]) => key.startsWith("test.")) ? "test" : entries[0]?.[0].split(".")[0] ?? "";
  return { split, items: entries.filter(([key]) => key.startsWith(`${split}.`)).map(([key, value]) => [key.slice(split.length + 1), value]) };
}

function ActiveModel({ model }: { model: ModelVersion }) {
  const { t } = useI18n();
  const { split, items } = headlineMetrics(model.metrics);
  return <article className="model-card">
    <header><div><h3>{model.model_name}</h3><p>{model.model_type} · <span className="mono">{model.version}</span></p></div><StatusBadge value={model.status} /></header>
    {items.length > 0 && <p>{t("Measured on the {split} split (unlabelled unless a precision or recall is shown)", { split: t(split) })}</p>}
    <div className="chips">{items.length ? items.map(([key, value]) => <span className="chip" key={key} title={`${split}.${key}: ${value}`}>{t(metricLabels[key] ?? key)} <strong>{metricValue(key, value)}</strong></span>) : <span className="chip">{t("No recorded measurement")}</span>}</div>
    <p>{t("Feature schema {schema}", { schema: model.feature_schema_version })} · {t("validated")} <TimestampDisplay value={model.validated_at} /></p>
  </article>;
}

function Lifecycle({ model, onClose }: { model: ModelVersion; onClose: () => void }) {
  const { t } = useI18n();
  const events = useQuery({ queryKey: ["model-events", model.id], queryFn: ({ signal }) => api<{ items: ModelEvent[] }>(`/models/${model.id}/events`, { signal }) });
  return <Panel title={t("Lifecycle of {name} {version}", { name: model.model_name, version: model.version })} action={<button className="button secondary" onClick={onClose}>{t("Close")}</button>}>
    {events.isPending ? <LoadingSkeleton rows={3} /> : events.isError ? <ErrorState message={events.error.message} retry={() => events.refetch()} /> : events.data.items.length ? <div className="timeline">{events.data.items.map(item => <div className="timeline-item" key={item.id}><span className="timeline-dot" /><div className="timeline-content"><div><strong>{item.action}</strong><small>{item.from_status ?? "—"} → {item.to_status} · {item.actor}</small><small>{item.reason}</small></div><TimestampDisplay value={item.created_at} /></div></div>)}</div> : <EmptyState title={t("No lifecycle events")} />}
    <h3 className="sub-heading">{t("All measurements")}</h3>
    <div className="kv-list">{Object.entries(model.metrics).map(([key, value]) => <div key={key}><span className="mono">{key}</span><strong className="mono">{metricValue(key, value)}</strong></div>)}</div>
  </Panel>;
}

type Pending = { model: ModelVersion; action: "activate" | "retire" } | { action: "restart" } | null;

export default function ModelsPage() {
  const { t } = useI18n();
  const canManage = useCanManage();
  const data = usePage<ModelVersion>("models");
  const createJob = useCreateJob();
  const [pending, setPending] = useState<Pending>(null);
  const [selected, setSelected] = useState<ModelVersion | null>(null);
  const [activated, setActivated] = useState(false);
  const active = data.data?.items.filter(row => row.is_active) ?? [];

  const columns: Column<ModelVersion>[] = [
    { key: "name", label: t("Model"), render: row => <><strong>{row.model_name}</strong><small className="muted"> · {row.model_type}</small></> },
    { key: "version", label: t("Version"), render: row => <span className="mono">{row.version}</span> },
    { key: "status", label: t("Status"), render: row => <StatusBadge value={row.status} /> },
    { key: "schema", label: t("Feature schema"), render: row => row.feature_schema_version },
    { key: "metrics", label: t("Measured metrics"), render: row => Object.keys(row.metrics).length ? <span title={Object.entries(row.metrics).map(([key, value]) => `${key}: ${value}`).join(" · ")}>{metricSummary(row.metrics)}</span> : <span className="muted">{t("Unverified")}</span> },
    { key: "created", label: t("Created"), render: row => <span className="nowrap"><TimestampDisplay value={row.created_at} /></span> },
    { key: "actions", label: t("Actions"), render: row => <div className="graph-controls">
      <button className="icon-button" title={t("Lifecycle")} aria-label={t("Lifecycle of {name} {version}", { name: row.model_name, version: row.version })} onClick={() => setSelected(row)}><History size={16} /></button>
      {canManage && (row.status === "candidate" || row.status === "retired") && <button className="button secondary" onClick={() => setPending({ model: row, action: "activate" })}><CheckCircle2 size={14} /> {t("Activate")}</button>}
      {canManage && row.status === "active" && <button className="button secondary" onClick={() => setPending({ model: row, action: "retire" })}><Archive size={14} /> {t("Retire")}</button>}
    </div> },
  ];

  const confirm = (reason: string) => {
    if (!pending) return;
    const request = pending.action === "restart"
      ? { kind: "service_action" as const, params: { service: "fusion", action: "restart" }, reason }
      : { kind: pending.action === "activate" ? "activate_model" as const : "retire_model" as const, params: { model_name: pending.model.model_name, version: pending.model.version }, reason };
    createJob.mutate(request, { onSuccess: () => { if (pending.action === "activate") setActivated(true); setPending(null); } });
  };
  const title = !pending ? "" : pending.action === "restart" ? t("Restart fusion") : pending.action === "activate" ? t("Activate {name} {version}", { name: pending.model.model_name, version: pending.model.version }) : t("Retire {name} {version}", { name: pending.model.model_name, version: pending.model.version });

  return <div className="section-stack">
    <div className="notice info">{t("Activation and retirement run as audited control jobs in the detector's image; the registry revalidates the artifact. Running detectors keep their model until fusion restarts.")} <Link href="/training">{t("Train a new version →")}</Link></div>
    {activated && <div className="notice warn empty-hint"><span>{t("Activation requested. Once the job succeeds, restart fusion so the detectors load the new active version.")}</span>{canManage && <button className="button primary" onClick={() => setPending({ action: "restart" })}><RotateCw size={14} /> {t("Restart fusion")}</button>}</div>}
    {selected && <Lifecycle model={selected} onClose={() => setSelected(null)} />}
    <Panel title={t("Active detectors")} action={<span className="subtle-note">{t("{count} active on this page", { count: active.length })}</span>}>
      {data.isPending ? <LoadingSkeleton rows={3} /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : active.length ? <div className="model-grid">{active.map(model => <ActiveModel model={model} key={model.id} />)}</div> : <EmptyState title={t("No active model version")} description={t("Activate a candidate below, or train one on the Training page.")} />}
    </Panel>
    <Panel title={t("Registry versions")} action={<span className="subtle-note">{t("Private artifact paths are hidden")}</span>}>
      {data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data.items.length ? <><DataTable columns={columns} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState title={t("No model versions found")} />}
    </Panel>
    <ReasonDialog open={pending !== null} title={title} confirmLabel={!pending ? "" : pending.action === "restart" ? t("Restart fusion") : pending.action === "activate" ? t("Activate") : t("Retire")} danger={pending?.action === "retire"} pending={createJob.isPending} error={createJob.error?.message ?? null} onClose={() => { setPending(null); createJob.reset(); }} onConfirm={confirm} description={pending?.action === "activate" ? <p>{t("The current active version of this family is retired in the same transaction. Review its evaluation first.")}</p> : pending?.action === "retire" ? <p>{t("With no active version the detector cannot start; activate another version first.")}</p> : <p>{t("Fusion reloads the active model versions; scoring pauses for a few seconds.")}</p>} />
  </div>;
}
