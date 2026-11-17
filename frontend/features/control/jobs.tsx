"use client";

import * as Dialog from "@radix-ui/react-dialog";
import { Ban, Loader2, X } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { DataTable, EmptyState, ErrorState, LoadingSkeleton, Pagination, Panel, TimestampDisplay, type Column } from "@/components/ui";
import { JOB_LABELS, useCanManage, useCancelJob, useJob, useJobs } from "@/features/control/hooks";
import { shortId } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { ControlJob, JobKind, JobStatus } from "@/types/operator";

const statusClass: Record<JobStatus, string> = {
  queued: "status-pending_approval",
  running: "status-investigating",
  succeeded: "status-successful",
  failed: "status-failed",
  cancelled: "status-cancelled",
};

export function JobStatusBadge({ status }: { status: JobStatus }) {
  const { t } = useI18n();
  return <span className={`badge status ${statusClass[status]}`}>{status === "running" && <Loader2 size={11} className="spin" />} {t(status)}</span>;
}

/** Asks for the audited reason (10–1000 characters) before a control request is recorded. */
export function ReasonDialog({ open, title, description, confirmLabel, danger = false, pending, error, onClose, onConfirm, initialReason = "" }: {
  open: boolean;
  title: string;
  description: ReactNode;
  confirmLabel: string;
  danger?: boolean;
  pending: boolean;
  error: string | null;
  onClose: () => void;
  onConfirm: (reason: string) => void;
  initialReason?: string;
}) {
  const { t } = useI18n();
  const [reason, setReason] = useState(initialReason);
  useEffect(() => { if (open) setReason(initialReason); }, [open, initialReason]);
  return <Dialog.Root open={open} onOpenChange={value => { if (!value && !pending) onClose(); }}>
    <Dialog.Portal><Dialog.Overlay className="dialog-overlay" /><Dialog.Content className="dialog-content">
      <Dialog.Title>{title}</Dialog.Title>
      <Dialog.Description asChild><div className="dialog-description">{description}</div></Dialog.Description>
      <label>{t("Reason")}<textarea rows={3} minLength={10} maxLength={1000} value={reason} onChange={event => setReason(event.target.value)} placeholder={t("Why is this needed? Recorded in the audit log (10–1000 characters)")} /></label>
      {error && <p role="alert" className="notice error">{error}</p>}
      <div className="dialog-actions">
        <button className="button secondary" disabled={pending} onClick={onClose}>{t("Cancel")}</button>
        <button className={danger ? "button danger" : "button primary"} disabled={pending || reason.trim().length < 10} onClick={() => onConfirm(reason.trim())}>{pending ? t("Recording…") : confirmLabel}</button>
      </div>
    </Dialog.Content></Dialog.Portal>
  </Dialog.Root>;
}

function Value({ value }: { value: unknown }) {
  if (value === null || value === undefined) return <span className="muted">—</span>;
  if (typeof value === "object") return <pre className="code-block small">{JSON.stringify(value, null, 2)}</pre>;
  return <span className="mono wrap">{String(value)}</span>;
}

/** Live detail of one job: request, timeline, outcome and process output. */
export function JobDetail({ id, onClose }: { id: string; onClose: () => void }) {
  const { t } = useI18n();
  const job = useJob(id);
  const canManage = useCanManage();
  const cancel = useCancelJob();
  const [confirming, setConfirming] = useState(false);
  const log = useRef<HTMLPreElement>(null);
  useEffect(() => { if (log.current) log.current.scrollTop = log.current.scrollHeight; }, [job.data?.log]);
  if (job.isPending) return <Panel><LoadingSkeleton rows={4} /></Panel>;
  if (job.isError) return <Panel><ErrorState message={job.error.message} retry={() => job.refetch()} /></Panel>;
  const data = job.data;
  const active = data.status === "queued" || data.status === "running";
  return <Panel title={`${t(JOB_LABELS[data.kind])} · ${shortId(data.id)}`} action={<div className="graph-controls">{canManage && active && !data.cancel_requested_at && <button className="button secondary" onClick={() => setConfirming(true)}><Ban size={15} /> {t("Cancel job")}</button>}<button className="icon-button" aria-label={t("Close")} onClick={onClose}><X size={17} /></button></div>}>
    <div className="detail-grid">
      <div className="detail-item"><small>{t("Status")}</small><strong><JobStatusBadge status={data.status} /></strong></div>
      <div className="detail-item"><small>{t("Requested by")}</small><strong className="mono">{data.requested_by}</strong></div>
      <div className="detail-item"><small>{t("Requested")}</small><strong><TimestampDisplay value={data.created_at} /></strong></div>
      <div className="detail-item"><small>{t("Worker")}</small><strong className="mono">{data.worker_id ?? t("Waiting for a worker")}</strong></div>
      <div className="detail-item"><small>{t("Started")}</small><strong><TimestampDisplay value={data.started_at} /></strong></div>
      <div className="detail-item"><small>{t("Finished")}</small><strong><TimestampDisplay value={data.finished_at} /></strong></div>
      <div className="detail-item span-2"><small>{t("Reason")}</small><strong>{data.reason}</strong></div>
    </div>
    {data.cancel_requested_at && active && <p className="notice warn">{t("Cancellation requested; the worker stops the process at its next check.")}</p>}
    {data.error && <p className="notice error">{data.error}</p>}
    <div className="grid-2 job-sections">
      <div><p className="eyebrow">{t("PARAMETERS")}</p><div className="kv-list">{Object.entries(data.params).map(([key, value]) => <div key={key}><span>{key}</span><Value value={value} /></div>)}</div></div>
      <div><p className="eyebrow">{t("RESULT")}</p>{data.result ? <div className="kv-list">{Object.entries(data.result).map(([key, value]) => <div key={key}><span>{key}</span><Value value={value} /></div>)}</div> : <p className="subtle-note">{active ? t("Available when the job finishes.") : t("No result recorded.")}</p>}</div>
    </div>
    <p className="eyebrow">{t("OUTPUT")}</p>
    <pre ref={log} className="code-block log" aria-live="polite">{data.log || t("No output yet.")}</pre>
    <ReasonDialog open={confirming} title={t("Cancel job")} description={<p>{t("A queued job is cancelled at once; a running one is stopped by the worker.")}</p>} confirmLabel={t("Cancel job")} danger pending={cancel.isPending} error={cancel.error?.message ?? null} onClose={() => setConfirming(false)} onConfirm={reason => cancel.mutate({ id: data.id, reason }, { onSuccess: () => setConfirming(false) })} />
  </Panel>;
}

/** Jobs of some kinds, newest first, with live status and a detail view. */
export function JobsPanel({ title, kinds, emptyHint, networkId }: { title: string; kinds?: JobKind[]; emptyHint?: string; networkId?: string }) {
  const { t } = useI18n();
  const [status, setStatus] = useState("");
  const listed = useJobs({ status, kinds });
  // Optionally only one network's jobs (filtered on this page of results).
  const jobs = networkId ? { ...listed, items: listed.items.filter(job => job.params.network_id === networkId) } : listed;
  const [selected, setSelected] = useState<string | null>(null);
  const columns: Column<ControlJob>[] = [
    { key: "id", label: t("Job"), render: row => <button className="link-button mono" onClick={() => setSelected(row.id)}>{shortId(row.id)}</button> },
    { key: "kind", label: t("Kind"), render: row => t(JOB_LABELS[row.kind]) },
    { key: "status", label: t("Status"), render: row => <JobStatusBadge status={row.status} /> },
    { key: "by", label: t("Requested by"), render: row => <span className="mono">{row.requested_by}</span> },
    { key: "created", label: t("Requested"), render: row => <span className="nowrap"><TimestampDisplay value={row.created_at} /></span> },
    { key: "reason", label: t("Reason"), render: row => <span className="reason-list" title={row.reason}>{row.reason}</span> },
  ];
  return <div className="section-stack">
    {selected && <JobDetail id={selected} onClose={() => setSelected(null)} />}
    <Panel title={title} action={<select aria-label={t("Job status filter")} value={status} onChange={event => { setStatus(event.target.value); jobs.setPage(1); }}><option value="">{t("Any status")}</option>{(["queued", "running", "succeeded", "failed", "cancelled"] as const).map(value => <option key={value} value={value}>{t(value)}</option>)}</select>}>
      {jobs.isPending ? <LoadingSkeleton /> : jobs.isError ? <ErrorState message={jobs.error.message} retry={() => jobs.refetch()} /> : jobs.items.length ? <><DataTable columns={columns} rows={jobs.items} rowKey={row => row.id} /><Pagination page={jobs.page} hasMore={jobs.data.has_more} onChange={jobs.setPage} /></> : <EmptyState title={t("No jobs yet")} description={emptyHint ?? t("Requests made from this console appear here with their live status.")} />}
    </Panel>
  </div>;
}
