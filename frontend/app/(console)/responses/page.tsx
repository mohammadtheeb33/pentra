"use client";

import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { DataTable, EmptyState, ErrorState, FilterBar, LoadingSkeleton, Pagination, Panel, StatusBadge, TimestampDisplay, type Column } from "@/components/ui";
import { ResponseActions } from "@/features/response-actions";
import { usePage } from "@/hooks/use-page";
import { api } from "@/lib/api";
import { shortId } from "@/lib/format";
import { useI18n } from "@/lib/i18n";
import type { ResponseAction } from "@/types/operator";

export default function ResponsesPage() {
  const { t } = useI18n();
  const [status, setStatus] = useState("");
  const [action, setAction] = useState("");
  const [dryRun, setDryRun] = useState("");
  const [selected, setSelected] = useState<ResponseAction | null>(null);
  const data = usePage<ResponseAction>("responses", { status, action, dry_run: dryRun });
  const detail = useQuery({ queryKey: ["response", selected?.id], queryFn: () => api<ResponseAction>(`/responses/${selected?.id}`), enabled: Boolean(selected?.id) });
  const current = detail.data ?? selected;
  const columns: Column<ResponseAction>[] = [
    { key: "id", label: t("Response"), render: row => <button className="button secondary mono" onClick={() => setSelected(row)}>{shortId(row.id)}</button> },
    { key: "threat", label: t("Threat"), render: row => <span className="mono">{shortId(row.threat_id)}</span> },
    { key: "action", label: t("Action"), render: row => row.action_type },
    { key: "status", label: t("Status"), render: row => <StatusBadge value={row.status} /> },
    { key: "mode", label: t("Mode"), render: row => row.dry_run ? t("Dry run") : row.lab_mode ? t("Lab live") : t("No lab") },
    { key: "target", label: t("Target"), render: row => <span className="mono">{row.target_id}</span> },
    { key: "requested", label: t("Requested by"), render: row => row.requested_by },
    { key: "approved", label: t("Approved by"), render: row => row.approved_by ?? "—" },
    { key: "time", label: t("Created"), render: row => <TimestampDisplay value={row.created_at} /> },
  ];

  return <div className="section-stack"><Panel title={t("Response register")} action={<span className="subtle-note">{t("Phase 4 state is authoritative")}</span>}>
    <FilterBar><select aria-label={t("Response status")} value={status} onChange={event => { setStatus(event.target.value); data.resetPage(); }}><option value="">{t("All statuses")}</option>{["recommended", "pending_approval", "approved", "executing", "successful", "failed", "rollback_pending", "rolling_back", "rolled_back", "rollback_failed", "cancelled"].map(item => <option key={item} value={item}>{t(item)}</option>)}</select><select aria-label={t("Response action")} value={action} onChange={event => { setAction(event.target.value); data.resetPage(); }}><option value="">{t("All actions")}</option>{["monitor", "alert", "rate_limit", "deploy_honeypot", "block", "isolate"].map(item => <option key={item} value={item}>{t(item)}</option>)}</select><select aria-label={t("Dry run filter")} value={dryRun} onChange={event => { setDryRun(event.target.value); data.resetPage(); }}><option value="">{t("All modes")}</option><option value="true">{t("Dry run")}</option><option value="false">{t("Live eligible")}</option></select></FilterBar>
    {data.isPending ? <LoadingSkeleton /> : data.isError ? <ErrorState message={data.error.message} retry={() => data.refetch()} /> : data.data?.items.length ? <><DataTable columns={columns} rows={data.data.items} rowKey={row => row.id} /><Pagination page={data.page} hasMore={data.data.has_more} onChange={data.updatePage} /></> : <EmptyState />}
  </Panel>{current && <Panel title={t("Response {id}", { id: shortId(current.id) })} action={<button className="button secondary" onClick={() => setSelected(null)}>{t("Close")}</button>}><div className="detail-grid"><div className="detail-item"><small>{t("Status")}</small><strong><StatusBadge value={current.status} /></strong></div><div className="detail-item"><small>{t("Action")}</small><strong>{current.action_type}</strong></div><div className="detail-item"><small>{t("Target")}</small><strong>{current.target_id}</strong></div><div className="detail-item"><small>{t("Approval mode")}</small><strong>{current.approval_mode}</strong></div><div className="detail-item"><small>{t("Policy decision")}</small><strong className="mono">{shortId(current.decision_id)}</strong></div><div className="detail-item"><small>{t("Started")}</small><strong><TimestampDisplay value={current.started_at} /></strong></div><div className="detail-item"><small>{t("Completed")}</small><strong><TimestampDisplay value={current.completed_at} /></strong></div><div className="detail-item"><small>{t("Reason")}</small><strong>{current.status_reason ?? "—"}</strong></div><div className="detail-item"><small>{t("Verification")}</small><strong>{current.verification_result ? JSON.stringify(current.verification_result) : t("Not recorded")}</strong></div><div className="detail-item"><small>{t("Rollback")}</small><strong>{current.rollback_result ? JSON.stringify(current.rollback_result) : current.rollback_requested_at ? t("Requested") : t("Not requested")}</strong></div></div><div style={{ marginTop: 22 }}><ResponseActions response={current} /></div></Panel>}</div>;
}
